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
package io.contexa.contexacore.autonomous.handler.handler;

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.blocking.BlockingSignalBroadcaster;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.SecurityEventContext;
import io.contexa.contexacore.autonomous.handler.SecurityEventHandler;
import io.contexa.contexacore.autonomous.processor.ProcessingResult;
import io.contexa.contexacore.autonomous.repository.ShadowAwareActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.audit.AgentDecisionRecord;
import io.contexa.contexacore.autonomous.service.IBlockedUserRecorder;
import io.contexa.contexacore.autonomous.service.DeletedAccountWriteFence;
import io.contexa.contexacore.autonomous.service.LearningPromotionService;
import io.contexa.contexacore.autonomous.service.VerificationLearningService;
import io.contexa.contexacore.autonomous.service.SecurityLearningService;
import io.contexa.contexacore.autonomous.service.UndecidedRequest;
import io.contexa.contexacore.autonomous.context.collector.ContextObservationRecorder;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.SecurityPlaneAgent;
import io.contexa.contexacore.autonomous.SecurityEventProcessor;
import io.contexa.contexacore.autonomous.tiered.SecurityDecision;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexacore.monitoring.ai.AiSecurityDecisionObservationWriter;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.std.rag.constants.VectorDocumentMetadata;
import io.contexa.contexacore.utils.ErrorLogThrottle;
import io.contexa.contexacore.autonomous.agent.AgentContainmentService;
import io.contexa.contexacore.autonomous.agent.AgentScopeService;
import io.contexa.contexacore.autonomous.signal.RiskSignal;
import io.contexa.contexacore.autonomous.signal.RiskSignalEmitter;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import lombok.extern.slf4j.Slf4j;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

@Slf4j
public class SecurityDecisionEnforcementHandler implements SecurityEventHandler {
    /**
     * Event metadata key holding a successful decision whose observation could not be
     * persisted. A retry of the same event reuses it instead of running the analysis again.
     */
    public static final String AUDIT_PENDING_PROCESSING_RESULT = "auditPendingProcessingResult";
    /**
     * Set on an event whose analysis failed and left a CHALLENGE no model decided in force, so that the agent asks
     * the model again while that CHALLENGE lasts.
     */
    public static final String JUDGE_AGAIN = "judgeAgainAfterTechnicalChallenge";
    /** The id of the decision row written for this attempt, from the write to the enforcement. */
    static final String CONSOLE_OBSERVATION_ID = "consoleObservationId";
    private static final String DECISION_AUDIT_PENDING = "decisionAuditPending";
    private static final String DECISION_AUDIT_PENDING_AT = "decisionAuditPendingAt";
    private static final Duration DEFAULT_AUDIT_FAILURE_COOLDOWN = Duration.ofSeconds(30);
    private static final Duration OBSERVATION_FAILURE_LOG_INTERVAL = Duration.ofMinutes(1);

    private final ErrorLogThrottle observationFailureLogThrottle = new ErrorLogThrottle(OBSERVATION_FAILURE_LOG_INTERVAL);
    private AgentContainmentService agentContainment;
    private AgentScopeService agentScopes;
    private List<RiskSignalEmitter> riskSignalEmitters = List.of();
    private final ZeroTrustActionRepository actionRedisRepository;
    private final SecurityLearningService securityLearningService;
    private final IBlockedUserRecorder blockedUserRecorder;
    private final BlockingSignalBroadcaster blockingDecisionRegistry;
    private final SecurityZeroTrustProperties securityZeroTrustProperties;
    private final Executor baselineLearningExecutor;
    private final Supplier<AiSecurityDecisionObservationWriter> aiSecurityDecisionObservationWriterSupplier;
    private final SecurityContextDataStore securityContextDataStore;
    private final ContextObservationRecorder contextObservationRecorder;
    private VerificationLearningService verificationLearningService;
    private LearningPromotionService learningPromotionService;
    private DeletedAccountWriteFence deletedAccountWriteFence;
    private ZeroTrustAction escalateTerminalAction;
    private ZeroTrustActionRepository shadowMemory;

    public SecurityDecisionEnforcementHandler(
            ZeroTrustActionRepository actionRedisRepository,
            SecurityLearningService securityLearningService,
            IBlockedUserRecorder blockedUserRecorder,
            BlockingSignalBroadcaster blockingDecisionRegistry) {
        this(actionRedisRepository, securityLearningService, blockedUserRecorder, blockingDecisionRegistry,
                null, Runnable::run, () -> null);
    }

    public SecurityDecisionEnforcementHandler(
            ZeroTrustActionRepository actionRedisRepository,
            SecurityLearningService securityLearningService,
            IBlockedUserRecorder blockedUserRecorder,
            BlockingSignalBroadcaster blockingDecisionRegistry,
            SecurityZeroTrustProperties securityZeroTrustProperties) {
        this(actionRedisRepository, securityLearningService, blockedUserRecorder, blockingDecisionRegistry,
                securityZeroTrustProperties, Runnable::run, () -> null);
    }

    public SecurityDecisionEnforcementHandler(
            ZeroTrustActionRepository actionRedisRepository,
            SecurityLearningService securityLearningService,
            IBlockedUserRecorder blockedUserRecorder,
            BlockingSignalBroadcaster blockingDecisionRegistry,
            SecurityZeroTrustProperties securityZeroTrustProperties,
            Executor baselineLearningExecutor) {
        this(actionRedisRepository, securityLearningService, blockedUserRecorder, blockingDecisionRegistry,
                securityZeroTrustProperties, baselineLearningExecutor, () -> null, null);
    }

    public SecurityDecisionEnforcementHandler(
            ZeroTrustActionRepository actionRedisRepository,
            SecurityLearningService securityLearningService,
            IBlockedUserRecorder blockedUserRecorder,
            BlockingSignalBroadcaster blockingDecisionRegistry,
            SecurityZeroTrustProperties securityZeroTrustProperties,
            Executor baselineLearningExecutor,
            Supplier<AiSecurityDecisionObservationWriter> aiSecurityDecisionObservationWriterSupplier) {
        this(actionRedisRepository, securityLearningService, blockedUserRecorder, blockingDecisionRegistry,
                securityZeroTrustProperties, baselineLearningExecutor,
                aiSecurityDecisionObservationWriterSupplier, null);
    }

    public SecurityDecisionEnforcementHandler(
            ZeroTrustActionRepository actionRedisRepository,
            SecurityLearningService securityLearningService,
            IBlockedUserRecorder blockedUserRecorder,
            BlockingSignalBroadcaster blockingDecisionRegistry,
            SecurityZeroTrustProperties securityZeroTrustProperties,
            Executor baselineLearningExecutor,
            Supplier<AiSecurityDecisionObservationWriter> aiSecurityDecisionObservationWriterSupplier,
            SecurityContextDataStore securityContextDataStore) {
        this(actionRedisRepository, securityLearningService, blockedUserRecorder, blockingDecisionRegistry,
                securityZeroTrustProperties, baselineLearningExecutor, aiSecurityDecisionObservationWriterSupplier,
                securityContextDataStore, null);
    }

    /**
     * @param contextObservationRecorder where the context collectors staged the request's observations; the handler
     *                                   commits them under the final outcome, null when nothing is staged
     */
    public SecurityDecisionEnforcementHandler(
            ZeroTrustActionRepository actionRedisRepository,
            SecurityLearningService securityLearningService,
            IBlockedUserRecorder blockedUserRecorder,
            BlockingSignalBroadcaster blockingDecisionRegistry,
            SecurityZeroTrustProperties securityZeroTrustProperties,
            Executor baselineLearningExecutor,
            Supplier<AiSecurityDecisionObservationWriter> aiSecurityDecisionObservationWriterSupplier,
            SecurityContextDataStore securityContextDataStore,
            ContextObservationRecorder contextObservationRecorder) {
        this.actionRedisRepository = actionRedisRepository;
        this.securityLearningService = securityLearningService;
        this.blockedUserRecorder = blockedUserRecorder;
        this.blockingDecisionRegistry = blockingDecisionRegistry;
        this.securityZeroTrustProperties = securityZeroTrustProperties;
        this.baselineLearningExecutor = baselineLearningExecutor != null ? baselineLearningExecutor : Runnable::run;
        this.aiSecurityDecisionObservationWriterSupplier = aiSecurityDecisionObservationWriterSupplier != null
                ? aiSecurityDecisionObservationWriterSupplier
                : () -> null;
        this.securityContextDataStore = securityContextDataStore;
        this.contextObservationRecorder = contextObservationRecorder;
    }

    private volatile boolean enforceRestrictiveDecisionDuringAuditOutage;

    public void setEnforceRestrictiveDecisionDuringAuditOutage(boolean enforceRestrictiveDecisionDuringAuditOutage) {
        this.enforceRestrictiveDecisionDuringAuditOutage = enforceRestrictiveDecisionDuringAuditOutage;
    }

    /** Holds the request a restriction stops so that it is learned once the user is verified. */
    public void setVerificationLearningService(VerificationLearningService verificationLearningService) {
        this.verificationLearningService = verificationLearningService;
    }

    /** Holds an allowed request whose first-seen values wait for promotion instead of learning it. */
    public void setLearningPromotionService(LearningPromotionService learningPromotionService) {
        this.learningPromotionService = learningPromotionService;
    }

    /** Leaves unenforced the result of a request whose account was deleted after it was taken in. */
    public void setDeletedAccountWriteFence(DeletedAccountWriteFence deletedAccountWriteFence) {
        this.deletedAccountWriteFence = deletedAccountWriteFence;
    }

    /**
     * Where SHADOW remembers what it decided (see {@link ShadowAwareActionRepository}). Without it a shadow decision is
     * only observed, and every request of a user is analysed again.
     */
    public void setShadowMemory(ZeroTrustActionRepository shadowMemory) {
        this.shadowMemory = shadowMemory;
    }

    /** What a final ESCALATE ends as (Layer2 terminal policy), null while allow-escalate-final-action keeps it. */
    public void setEscalateTerminalAction(ZeroTrustAction escalateTerminalAction) {
        this.escalateTerminalAction = escalateTerminalAction;
    }

    private boolean isEnforcementDisabled() {
        return securityZeroTrustProperties != null && !securityZeroTrustProperties.isEnforcementEnabled();
    }

    @Override
    public boolean handle(SecurityEventContext context) {
        SecurityEvent event = context.getSecurityEvent();
        if (!isCurrentProcessingOwner(event)) {
            markStaleResultDiscarded(event);
            return true;
        }
        Object resultObj = context.getMetadata().get("processingResult");
        if (!(resultObj instanceof ProcessingResult result) || !result.isSuccess()) {
            ProcessingResult failedResult = resultObj instanceof ProcessingResult value ? value : null;
            recordAiSecurityDecisionObservation(context.getSecurityEvent(), failedResult, ZeroTrustAction.PENDING_ANALYSIS);
            // No decision was reached: the session's narrative keeps the request, nothing is learned from it.
            commitContextObservations(event, null, false);
            return true;
        }
        endEscalate(result);
        if (UndecidedRequest.is(event.getMetadata(), result)) {
            // Refused as undecided. Nothing is kept on its user, and the handlers after this one read it so.
            result.setAction(ZeroTrustAction.PENDING_ANALYSIS.name());
            event.addMetadata("runtimeEnforcementMode", isEnforcementSuppressed(event) ? "SHADOW" : "ENFORCE");
            recordAiSecurityDecisionObservation(event, result, ZeroTrustAction.PENDING_ANALYSIS);
            commitContextObservations(event, null, false);
            return true;
        }
        String userId = event.getUserId();
        if (userId == null || userId.isBlank()) {
            recordAiSecurityDecisionObservation(event, result, ZeroTrustAction.fromString(result.getAction()));
            commitContextObservations(event, result.getAction(), false);
            return true;
        }

        boolean sideEffectsEnabled = !isEnforcementSuppressed(event);
        // Asked before the observations are committed: a held request is marked so that the work profile leaves it
        // out. Applied in SHADOW as well so single-shot observations still pass LearningPromotionService before
        // warming the production baseline.
        boolean heldForPromotion = ZeroTrustAction.fromString(result.getAction()) == ZeroTrustAction.ALLOW
                && holdsForPromotion(event);

        Enforcement enforcement;
        try {
            // A retry carries the metadata of the attempt before it; its decision row is not this attempt's.
            if (event.getMetadata() != null) {
                event.getMetadata().remove(CONSOLE_OBSERVATION_ID);
            }
            enforcement = enforceDecision(decisionKey(event, userId), event, result, sideEffectsEnabled);
            recordConsoleEnforcement(event, enforcement);
            // What the enforcement did, for the decision record written after it.
            event.addMetadata(AgentDecisionRecord.ENFORCEMENT_OUTCOME, switch (enforcement) {
                case APPLIED -> AgentDecisionRecord.APPLIED;
                case KEPT_STRICTER -> AgentDecisionRecord.KEPT_STRICTER;
                case SHADOW, SHADOW_APPLIED, SHADOW_KEPT_STRICTER -> AgentDecisionRecord.OBSERVED_ONLY;
                case NOT_OWNER -> AgentDecisionRecord.DISCARDED;
            });
            // A decision on an agent's request may narrow its later requests; the step reaches the
            // decision record with the agent's other steps.
            if (sideEffectsEnabled && (enforcement == Enforcement.APPLIED || enforcement == Enforcement.KEPT_STRICTER)) {
                narrowAgentScope(event, result);
            }
            // A decision that changed the subject's risk level is sent out to the host's receivers.
            if (sideEffectsEnabled && enforcement == Enforcement.APPLIED) {
                emitRiskSignal(event, decisionKey(event, userId), result);
            }
            if (enforcement == Enforcement.APPLIED
                    && ZeroTrustAction.fromString(result.getAction()) == ZeroTrustAction.ALLOW && verifiedResend(event)) {
                // The passed step-up answered this very request: it is learned as verified and waits for nothing.
                event.getMetadata().remove(VectorDocumentMetadata.LEARNING_STATE);
                heldForPromotion = false;
            }
            if (enforcement != Enforcement.NOT_OWNER && isCurrentProcessingOwner(event)) {
                // Only a decision that stands is learnable, the decision of SHADOW that stands in its memory as much as an
                // applied one: SHADOW decides as ENFORCE does, so that its statistics are those of ENFORCE. An ALLOW kept
                // out by a stricter action in effect is committed as decided but not learned.
                commitContextObservations(event, result.getAction(), standing(enforcement));
                if (!shadowed(enforcement)) {
                    holdForVerification(event, result.getAction());
                } else if (learnsShadowChallenge(enforcement, result)) {
                    learnShadowChallenge(event);
                }
            }
        } catch (UnauditedFinalDecisionException e) {
            // Already reported through the throttled observation failure log.
            context.markAsFailed(e.getMessage());
            return false;
        } catch (Exception e) {
            log.error("[SecurityDecisionEnforcementHandler] Error enforcing decision: eventId={}", event.getEventId(), e);
            context.markAsFailed("Security decision enforcement failed: " + e.getMessage());
            return false;
        }

        if (standing(enforcement)
                && ZeroTrustAction.fromString(result.getAction()) == ZeroTrustAction.ALLOW) {
            // The learning runs on another thread while this request goes on through the next handlers, so it
            // is handed a copy of the event taken here; what either side writes never reaches the other's map.
            SecurityEvent learned = event.detachedCopy();
            Runnable learning = heldForPromotion ? promotionHold(event, learned)
                    : () -> learnFromResult(userId, learned, result);
            CompletableFuture.runAsync(learning, baselineLearningExecutor)
                    .exceptionally(ex -> {
                        log.error("[SecurityDecisionEnforcementHandler] Baseline learning failed (non-critical): userId={}", userId, ex);
                        return null;
                    });
        }

        return true;
    }

    /**
     * Every final decision passes here, so a result that names no final action (an ESCALATE, no action, one this handler
     * does not know) ends by the Layer2 terminal policy, whichever strategy left it; the audit and the handlers after
     * this one read the same action. allow-escalate-final-action keeps it.
     */
    private void endEscalate(ProcessingResult result) {
        String action = result.getAction();
        if (escalateTerminalAction == null || (action != null && !action.isBlank()
                && ZeroTrustAction.fromString(action) != ZeroTrustAction.ESCALATE)) {
            return;
        }
        log.error("[SecurityDecisionEnforcementHandler] A result named no final action, ending as {}: action={}",
                escalateTerminalAction, action);
        result.setAction(escalateTerminalAction.name());
        result.setTechnicalFallbackApplied(true);
        result.setTechnicalFallbackCategory("NO_FINAL_ACTION");
        result.setTechnicalFallbackReason("The result named no final action");
        result.setTechnicalFallbackAction(escalateTerminalAction.name());
    }

    /** What the enforcement of a decision did, so that only an applied decision is learned. */
    private enum Enforcement {
        /** The decision is the action in effect. */
        APPLIED,
        /** The processing ownership lapsed and the result was discarded. */
        NOT_OWNER,
        /** The decision was observed in a shadow boundary without runtime effect and without a memory of it. */
        SHADOW,
        /** SHADOW: the decision stands in the memory of SHADOW, as an applied one stands in the store, and nothing was applied. */
        SHADOW_APPLIED,
        /** SHADOW: a stricter decision stays in the memory of SHADOW. */
        SHADOW_KEPT_STRICTER,
        /** A stricter user-level action stays in effect, so the less strict decision was not written. */
        KEPT_STRICTER
    }

    /** Whether the decision stands (is the one in force, or in the memory of SHADOW): what is learned from an ALLOW. */
    private static boolean standing(Enforcement enforcement) {
        return enforcement == Enforcement.APPLIED || enforcement == Enforcement.SHADOW_APPLIED;
    }

    private static boolean shadowed(Enforcement enforcement) {
        return enforcement == Enforcement.SHADOW || enforcement == Enforcement.SHADOW_APPLIED
                || enforcement == Enforcement.SHADOW_KEPT_STRICTER;
    }

    private Enforcement enforceDecision(String userId, SecurityEvent event, ProcessingResult result,
                                        boolean sideEffectsEnabled) {
        if (!isCurrentProcessingOwner(event)) {
            markStaleResultDiscarded(event);
            return Enforcement.NOT_OWNER;
        }
        String action = result.getAction();
        ZeroTrustAction ztAction;
        if (action == null || action.isBlank()) {
            ztAction = ZeroTrustAction.ESCALATE;
            log.warn("[SecurityDecisionEnforcementHandler] LLM returned no action, defaulting to ESCALATE: userId={}", userId);
        } else {
            ztAction = ZeroTrustAction.fromString(action);
        }

        Map<String, Object> additionalFields = new HashMap<>();
        additionalFields.put("riskScore", result.resolveAuditRiskScore());
        additionalFields.put("confidence", result.resolveAuditConfidence());
        additionalFields.put("reasoning", result.getReasoning());
        additionalFields.put("reasoningSummary", summarizeReasoning(result.getReasoning()));
        additionalFields.put("threatEvidence", result.getThreatIndicators() != null
                ? String.join(", ", result.getThreatIndicators()) : "");
        additionalFields.put("analysisDepth", result.getAiAnalysisLevel());
        putIfPresent(additionalFields, "requestId", resolveRequestId(event));
        if (result.getProposedAction() != null && !result.getProposedAction().isBlank()) {
            additionalFields.put("llmProposedAction", result.getProposedAction());
        }
        putIfPresent(additionalFields, ZeroTrustActionRepository.LLM_DECISION_PRESENT, result.getLlmDecisionPresent());
        // No model reached this CHALLENGE; a model's own decision, a broken format around a readable action
        // included, says so and is not marked.
        boolean technicalChallenge = ztAction == ZeroTrustAction.CHALLENGE
                && Boolean.FALSE.equals(result.getLlmDecisionPresent());
        if (technicalChallenge) {
            additionalFields.put(ZeroTrustActionRepository.TECHNICAL_CHALLENGE, true);
        }
        putIfPresent(additionalFields, "technicalFallbackApplied", result.getTechnicalFallbackApplied());
        putIfPresent(additionalFields, "technicalFallbackCategory", result.getTechnicalFallbackCategory());
        putIfPresent(additionalFields, "technicalFallbackReason", result.getTechnicalFallbackReason());
        putIfPresent(additionalFields, "technicalFallbackAction", result.getTechnicalFallbackAction());
        putIfPresent(additionalFields, "responseActionFallbackApplied", result.getResponseActionFallbackApplied());
        putIfPresent(additionalFields, "responseActionFallbackCategory", result.getResponseActionFallbackCategory());
        putIfPresent(additionalFields, "responseActionFallbackReason", result.getResponseActionFallbackReason());
        putIfPresent(additionalFields, "responseActionFallbackAction", result.getResponseActionFallbackAction());
        putIfPresent(additionalFields, "fieldProvenance", result.getFieldProvenance());
        if (Boolean.TRUE.equals(result.getAutonomyConstraintApplied())) {
            additionalFields.put("autonomyConstraintApplied", true);
            additionalFields.put("autonomyConstraintSummary", result.getAutonomyConstraintSummary());
            if (result.getAutonomyConstraintReasons() != null && !result.getAutonomyConstraintReasons().isEmpty()) {
                additionalFields.put("autonomyConstraintReasons", result.getAutonomyConstraintReasons());
            }
            putIfPresent(additionalFields, "autonomyConstraintPolicy", result.getAutonomyConstraintPolicy());
            putIfPresent(additionalFields, "autonomyConstraintSource", result.getAutonomyConstraintSource());
            putIfPresent(additionalFields, "autonomyConstraintVersion", result.getAutonomyConstraintVersion());
        }
        String contextBindingHash = resolveContextBindingHash(event);
        if (contextBindingHash != null) {
            additionalFields.put("contextBindingHash", contextBindingHash);
        }

        event.addMetadata("runtimeEnforcementMode", sideEffectsEnabled ? "ENFORCE" : "SHADOW");
        String observationId = recordAiSecurityDecisionObservation(event, result, ztAction);
        if (observationId != null && !observationId.isBlank()) {
            event.addMetadata(CONSOLE_OBSERVATION_ID, observationId);
        }

        if (!sideEffectsEnabled) {
            additionalFields.put("shadowMode", true);
            additionalFields.put("shadowReason", resolveSuppressionReason(event));
            log.info("[SecurityDecisionEnforcementHandler][SHADOW] Observation-only: decision remembered for SHADOW only, nothing applied. userId={}, ztAction={}, proposedAction={}",
                    userId, ztAction, result.getProposedAction());
            Enforcement shadowOutcome = rememberInShadow(userId, event, result, ztAction, additionalFields, technicalChallenge, observationId, contextBindingHash);
            logDecisionSummary(false, userId, event, result, ztAction, shadowOutcome);
            return shadowOutcome;
        }

        // The persisted observation is both the audit record of the decision and the idempotency
        // record that lets a retry restore it without another analysis, so no runtime action is
        // applied without it.
        if (observationId == null || observationId.isBlank()) {
            retainUnauditedDecision(actionRedisRepository, userId, event, result, ztAction, contextBindingHash);
            if (enforceRestrictiveDecisionDuringAuditOutage
                    && (ztAction == ZeroTrustAction.BLOCK
                    || ztAction == ZeroTrustAction.ESCALATE
                    || ztAction == ZeroTrustAction.CHALLENGE)) {
                try {
                    Map<String, Object> protective = new LinkedHashMap<>(additionalFields);
                    protective.put("auditPendingProtectiveEnforcement", true);
                    actionRedisRepository.writeFinalAction(userId, ztAction, protective);
                } catch (RuntimeException protectiveEx) {
                    log.error("[SecurityDecisionEnforcementHandler] Protective restrictive write during audit outage failed: userId={}, action={}",
                            userId, ztAction, protectiveEx);
                }
            }
            throw new UnauditedFinalDecisionException();
        }
        additionalFields.put("observationId", observationId);
        putIfPresent(additionalFields, "processingGeneration",
                metadataText(event, SecurityPlaneAgent.EVENT_PROCESSING_OWNER_TOKEN));

        if (!isCurrentProcessingOwner(event)) {
            markStaleResultDiscarded(event);
            return Enforcement.NOT_OWNER;
        }
        ZeroTrustActionRepository.FinalActionWrite written =
                actionRedisRepository.writeFinalAction(userId, ztAction, additionalFields);
        if (written == null || written == ZeroTrustActionRepository.FinalActionWrite.FAILED) {
            throw new IllegalStateException("Runtime action did not converge with persisted final observation");
        }
        releaseDecisionAuditPending(actionRedisRepository, userId, contextBindingHash, event);
        if (written == ZeroTrustActionRepository.FinalActionWrite.KEPT_STRICTER) {
            logDecisionSummary(true, userId, event, result, ztAction, Enforcement.KEPT_STRICTER);
            return Enforcement.KEPT_STRICTER;
        }

        if (technicalChallenge) {
            event.addMetadata(JUDGE_AGAIN, true);
        }
        if (ztAction == ZeroTrustAction.BLOCK) {
            handleBlockDecision(userId, event, result);
        }
        logDecisionSummary(true, userId, event, result, ztAction, Enforcement.APPLIED);
        return Enforcement.APPLIED;
    }

    private void logDecisionSummary(boolean enforcing, String userId, SecurityEvent event, ProcessingResult result,
                                    ZeroTrustAction ztAction, Enforcement outcome) {
        String mode = enforcing ? "ENFORCE" : "SHADOW";
        String resource = firstNonBlank(
                metadataText(event, "resourceId"),
                metadataText(event, "resource"),
                "unknown");
        String httpMethod = metadataText(event, "httpMethod");
        String requestPath = firstNonBlank(
                metadataText(event, "requestPath"),
                metadataText(event, "requestUri"),
                "-");
        String pathDisplay = httpMethod != null && !httpMethod.isBlank() ? httpMethod + " " + requestPath : requestPath;
        String codes = formatReasonCodes(result);
        String summary = summarizeReasoning(result.getReasoning());
        String effect = describeDecisionEffect(enforcing, ztAction, outcome);
        log.info("[Contexa][Decision] mode={}, user={}, resource={}, path={}, action={}, outcome={}, latencyMs={}, reasonCodes={}, reasoning=\"{}\", effect=\"{}\"",
                mode, userId, resource, pathDisplay, ztAction, outcome, result.getProcessingTimeMs(), codes, summary, effect);
    }

    private static String firstNonBlank(String... candidates) {
        for (String candidate : candidates) {
            if (candidate != null && !candidate.isBlank()) {
                return candidate;
            }
        }
        return "unknown";
    }

    private static String formatReasonCodes(ProcessingResult result) {
        if (result == null || result.getReasonCodes() == null || result.getReasonCodes().isEmpty()) {
            return "[]";
        }
        List<String> items = new ArrayList<>();
        for (var citation : result.getReasonCodes()) {
            if (citation == null) {
                continue;
            }
            if (citation.fact() != null && !citation.fact().isBlank()) {
                items.add(citation.code() + ":" + citation.fact());
            } else if (citation.code() != null && !citation.code().isBlank()) {
                items.add(citation.code());
            }
        }
        return items.toString();
    }

    private static String describeDecisionEffect(boolean enforcing, ZeroTrustAction ztAction, Enforcement outcome) {
        if (!enforcing) {
            return ztAction == ZeroTrustAction.ALLOW
                    ? "Observed only (SHADOW); access permitted"
                    : "Observed only (SHADOW); in ENFORCE mode this would enforce " + ztAction;
        }
        if (outcome == Enforcement.KEPT_STRICTER) {
            return "Stricter active restriction retained for this user";
        }
        return switch (ztAction) {
            case ALLOW -> "Access permitted; subsequent same-context async calls reuse ALLOW";
            case CHALLENGE -> "Step-up/MFA verification required on current sync call or next request";
            case BLOCK -> "User access blocked immediately";
            case ESCALATE -> "Access held pending security review (HTTP 423)";
            case PENDING_ANALYSIS -> "Analysis pending";
        };
    }

    /**
     * SHADOW decides as ENFORCE does and applies nothing: it keeps the decision in its memory, under the rules of the
     * store (a stricter decision stays), so that the next requests of the user are answered by it and not analysed again.
     * No block, no narrowing of an agent's scope, no risk signal, no held request: what restricts the user is not done.
     * A failing memory does not fail a decision that applies nothing.
     */
    private Enforcement rememberInShadow(String userId, SecurityEvent event, ProcessingResult result, ZeroTrustAction ztAction,
                                         Map<String, Object> fields, boolean technicalChallenge, String observationId,
                                         String contextBindingHash) {
        if (shadowMemory == null || securityZeroTrustProperties == null || !securityZeroTrustProperties.allowsLlmAnalysis()
                || !isEnforcementDisabled() || discardsAsOfADeletedAccount(event)) {
            return Enforcement.SHADOW;
        }
        if (observationId == null || observationId.isBlank()) {
            // The store that records decisions refuses them. ENFORCE keeps the decision for the retry of the event and
            // suspends new analysis of the actor's context for a while, or each request would ask the model again while
            // nothing can be recorded; SHADOW does the same in its own memory, or a trial would cost several times more
            // than ENFORCE exactly when the store is down.
            retainUnauditedDecision(shadowMemory, userId, event, result, ztAction, contextBindingHash);
            throw new UnauditedFinalDecisionException();
        }
        // The store takes a final decision bound to the observation that records it, the memory of SHADOW as the store of ENFORCE.
        fields.put("observationId", observationId);
        putIfPresent(fields, "processingGeneration", metadataText(event, SecurityPlaneAgent.EVENT_PROCESSING_OWNER_TOKEN));
        if (!isCurrentProcessingOwner(event)) {
            markStaleResultDiscarded(event);
            return Enforcement.NOT_OWNER;
        }
        try {
            ZeroTrustActionRepository.FinalActionWrite written = shadowMemory.writeFinalAction(userId, ztAction, fields);
            if (written == null || written == ZeroTrustActionRepository.FinalActionWrite.FAILED) {
                log.warn("[SecurityDecisionEnforcementHandler][SHADOW] The memory of SHADOW did not take the decision: userId={}", userId);
                return Enforcement.SHADOW;
            }
            releaseDecisionAuditPending(shadowMemory, userId, contextBindingHash, event);
            if (written == ZeroTrustActionRepository.FinalActionWrite.KEPT_STRICTER) {
                return Enforcement.SHADOW_KEPT_STRICTER;
            }
            if (technicalChallenge) {
                event.addMetadata(JUDGE_AGAIN, true);
            }
            return Enforcement.SHADOW_APPLIED;
        } catch (RuntimeException e) {
            log.warn("[SecurityDecisionEnforcementHandler][SHADOW] The memory of SHADOW failed: userId={}", userId, e);
            return Enforcement.SHADOW;
        }
    }

    public void restoreFinalDecision(
            SecurityEvent event, AiSecurityDecisionObservationWriter.PersistedFinalDecision persisted) {
        requireCurrentProcessingOwner(event);
        boolean shadowed = isEnforcementSuppressed(event)
                || "SHADOW".equalsIgnoreCase(persisted.decisionBoundaryMode())
                || "SHADOW".equalsIgnoreCase(persisted.runtimeEnforcementMode());
        if (shadowed && (shadowMemory == null
                || !isEnforcementDisabled()
                || (securityZeroTrustProperties != null && !securityZeroTrustProperties.allowsLlmAnalysis())
                || discardsAsOfADeletedAccount(event))) {
            return;
        }

        // Legacy records without a mode retain the current global/event boundary.
        String userId = event.getUserId();
        if (userId == null || userId.isBlank()) {
            userId = metadataText(event, "userId");
        }
        userId = decisionKey(event, userId);
        ZeroTrustAction recorded = ZeroTrustAction.fromString(persisted.finalAction());
        // An earlier version recorded this ESCALATE as final; it ends as a final ESCALATE does now.
        ZeroTrustAction action = recorded == ZeroTrustAction.ESCALATE && escalateTerminalAction != null
                ? escalateTerminalAction : recorded;
        Map<String, Object> fields = new HashMap<>();
        fields.put("observationId", persisted.observationId());
        fields.put("processingGeneration", persisted.processingGeneration());
        fields.put("persistedFinalReused", true);
        putIfPresent(fields, "requestId", persisted.requestId());
        putIfPresent(fields, "contextBindingHash", persisted.contextBindingHash());
        putIfPresent(fields, "reasoning", persisted.reasoning());
        putIfPresent(fields, ZeroTrustActionRepository.LLM_DECISION_PRESENT, persisted.llmDecisionPresent());
        // Restored, a CHALLENGE no model decided stays the short one it was.
        boolean technicalChallenge = action == ZeroTrustAction.CHALLENGE
                && Boolean.FALSE.equals(persisted.llmDecisionPresent());
        if (technicalChallenge) {
            fields.put(ZeroTrustActionRepository.TECHNICAL_CHALLENGE, true);
        }
        requireCurrentProcessingOwner(event);
        if (shadowed) {
            // The decision was made in SHADOW: it stands in the memory of SHADOW, as the restored decision of ENFORCE stands in
            // the store, and nothing that restricts the user is done.
            ZeroTrustActionRepository.FinalActionWrite remembered = shadowMemory.writeFinalAction(userId, action, fields);
            if (remembered == null || remembered == ZeroTrustActionRepository.FinalActionWrite.FAILED) {
                throw new IllegalStateException("Persisted final decision did not converge to the memory of SHADOW");
            }
            releaseDecisionAuditPending(shadowMemory, userId,
                    persisted.contextBindingHash() != null ? persisted.contextBindingHash() : resolveContextBindingHash(event), event);
            if (technicalChallenge && remembered == ZeroTrustActionRepository.FinalActionWrite.APPLIED) {
                event.addMetadata(JUDGE_AGAIN, true);
            }
            commitContextObservations(event, action.name(), remembered == ZeroTrustActionRepository.FinalActionWrite.APPLIED);
            return;
        }
        ZeroTrustActionRepository.FinalActionWrite written = actionRedisRepository.writeFinalAction(userId, action, fields);
        if (written == null || written == ZeroTrustActionRepository.FinalActionWrite.FAILED) {
            throw new IllegalStateException("Persisted final decision did not converge to runtime action");
        }
        if (technicalChallenge && written == ZeroTrustActionRepository.FinalActionWrite.APPLIED) {
            event.addMetadata(JUDGE_AGAIN, true);
        }
        releaseDecisionAuditPending(actionRedisRepository, userId,
                persisted.contextBindingHash() != null ? persisted.contextBindingHash() : resolveContextBindingHash(event),
                event);
        if (action == ZeroTrustAction.BLOCK) {
            ProcessingResult result = ProcessingResult.builder()
                    .success(true).action(action.name()).reasoning(persisted.reasoning()).build();
            handleBlockDecision(userId, event, result);
        }
        commitContextObservations(event, action.name(), written == ZeroTrustActionRepository.FinalActionWrite.APPLIED);
        holdForVerification(event, action.name());
    }

    /** Whether the allowed request waits for promotion before it is learned; false without the service. */
    private boolean holdsForPromotion(SecurityEvent event) {
        if (learningPromotionService == null) {
            return false;
        }
        try {
            return learningPromotionService.holds(event);
        } catch (RuntimeException e) {
            log.error("[SecurityDecisionEnforcementHandler] Failed to ask the learning promotion: eventId={}",
                    event.getEventId(), e);
            return false;
        }
    }

    /** Whether the allowed request is the one its user sent again after the step-up; false without the service. */
    private boolean verifiedResend(SecurityEvent event) {
        if (verificationLearningService == null) {
            return false;
        }
        try {
            return verificationLearningService.verifiedResend(event);
        } catch (RuntimeException e) {
            log.error("[SecurityDecisionEnforcementHandler] Failed to ask for a verified request: eventId={}",
                    event.getEventId(), e);
            return false;
        }
    }

    /**
     * The hold of a request that waits for promotion, given up when the application refuses the request after its
     * decision, whether the hold was made by then or not.
     */
    private Runnable promotionHold(SecurityEvent event, SecurityEvent held) {
        if (contextObservationRecorder == null) {
            return () -> holdForPromotion(held);
        }
        AtomicBoolean refused = new AtomicBoolean();
        Runnable release = learningPromotionService.release(event);
        contextObservationRecorder.whenRefused(event, store -> {
            refused.set(true);
            release.run();
        }, event.getUserId());
        return () -> {
            if (refused.get()) {
                return;
            }
            holdForPromotion(held);
            if (refused.get()) {
                release.run();
            }
        };
    }

    private void holdForPromotion(SecurityEvent event) {
        // The hold runs on the learning executor after the enforcement, so the purge may have run in between; a
        // held request is learned with the user's next promotion, which would be a later account's.
        if (discardsAsOfADeletedAccount(event)) {
            return;
        }
        try {
            learningPromotionService.hold(event);
        } catch (RuntimeException e) {
            log.error("[SecurityDecisionEnforcementHandler] Failed to hold a request for promotion: eventId={}",
                    event.getEventId(), e);
        }
    }

    /**
     * Holds the request a restriction stops (CHALLENGE, ESCALATE or BLOCK, as enforced: no action is ESCALATE) so that
     * it is learned once the user is verified.
     */
    private void holdForVerification(SecurityEvent event, String action) {
        if (verificationLearningService == null) {
            return;
        }
        ZeroTrustAction enforced = action == null || action.isBlank()
                ? ZeroTrustAction.ESCALATE : ZeroTrustAction.fromString(action);
        if (enforced != ZeroTrustAction.CHALLENGE && enforced != ZeroTrustAction.ESCALATE
                && enforced != ZeroTrustAction.BLOCK) {
            return;
        }
        try {
            verificationLearningService.hold(event, enforced);
        } catch (RuntimeException e) {
            log.error("[SecurityDecisionEnforcementHandler] Failed to hold a stopped request: eventId={}",
                    event.getEventId(), e);
        }
    }

    /**
     * Whether a CHALLENGE the memory of SHADOW holds is learned as ENFORCE learns a request once its user passed
     * the step-up (setting baseline.learning.shadow-challenge-as-verified, off by default).
     */
    private boolean learnsShadowChallenge(Enforcement enforcement, ProcessingResult result) {
        return enforcement == Enforcement.SHADOW_APPLIED && verificationLearningService != null
                && ZeroTrustAction.fromString(result.getAction()) == ZeroTrustAction.CHALLENGE
                && securityZeroTrustProperties != null && securityZeroTrustProperties.getBaseline() != null
                && securityZeroTrustProperties.getBaseline().getLearning() != null
                && securityZeroTrustProperties.getBaseline().getLearning().isShadowChallengeAsVerified();
    }

    /** Learns the request on the learning executor, from a copy of the event taken here. */
    private void learnShadowChallenge(SecurityEvent event) {
        SecurityEvent learned = event.detachedCopy();
        CompletableFuture.runAsync(() -> verificationLearningService.learnShadowChallenge(learned), baselineLearningExecutor)
                .exceptionally(ex -> {
                    log.error("[SecurityDecisionEnforcementHandler] Shadow challenge learning failed (non-critical): userId={}",
                            learned.getUserId(), ex);
                    return null;
                });
    }

    /** Records the request's staged context observations under its final outcome, once. */
    private void commitContextObservations(SecurityEvent event, String outcome, boolean enforced) {
        if (contextObservationRecorder == null) {
            return;
        }
        try {
            contextObservationRecorder.commit(event, outcome != null && !outcome.isBlank() ? outcome : null, enforced);
        } catch (RuntimeException e) {
            log.error("[SecurityDecisionEnforcementHandler] Failed to record context observations: eventId={}",
                    event.getEventId(), e);
        }
    }

    private void requireCurrentProcessingOwner(SecurityEvent event) {
        if (!isCurrentProcessingOwner(event)) {
            markStaleResultDiscarded(event);
            throw new IllegalStateException("Security decision processing ownership is stale or expired");
        }
    }

    /** What stops an agent whose request a BLOCK decided. */
    public void setAgentContainment(AgentContainmentService agentContainment) {
        this.agentContainment = agentContainment;
    }

    /** Where the risk level changes Contexa's decisions make are sent; none by default. */
    public void setRiskSignalEmitters(List<RiskSignalEmitter> riskSignalEmitters) {
        this.riskSignalEmitters = riskSignalEmitters != null ? List.copyOf(riskSignalEmitters) : List.of();
    }

    private void emitRiskSignal(SecurityEvent event, String decisionKey, ProcessingResult result) {
        if (riskSignalEmitters.isEmpty()) {
            return;
        }
        ZeroTrustAction current = ZeroTrustAction.fromString(result.getAction());
        String currentLevel = RiskSignal.levelOf(current);
        if (currentLevel == null) {
            return;
        }
        String previousLevel;
        try {
            previousLevel = RiskSignal.levelOf(actionRedisRepository.getPreviousActionFromHash(decisionKey));
        } catch (RuntimeException e) {
            log.error("[SecurityDecisionEnforcementHandler] The previous decision could not be read: key={}",
                    decisionKey, e);
            return;
        }
        if (currentLevel.equals(previousLevel)) {
            return;
        }
        ZeroTrustSubject subject = ZeroTrustSubject.of(event);
        RiskSignal signal = new RiskSignal(subject != null ? subject.tenantId() : null, event.getUserId(),
                subject != null ? subject.agentId() : null, previousLevel != null ? previousLevel : RiskSignal.LOW,
                currentLevel, current, result.getReasoning(), Instant.now());
        for (RiskSignalEmitter emitter : riskSignalEmitters) {
            try {
                emitter.emit(signal);
            } catch (RuntimeException e) {
                log.error("[SecurityDecisionEnforcementHandler] A risk signal emitter failed: emitter={}",
                        emitter.getClass().getName(), e);
            }
        }
    }

    /** What narrows an agent's later requests after a decision on one of them. */
    public void setAgentScopes(AgentScopeService agentScopes) {
        this.agentScopes = agentScopes;
    }

    private void narrowAgentScope(SecurityEvent event, ProcessingResult result) {
        if (agentScopes == null) {
            return;
        }
        try {
            agentScopes.onDecision(event, result).ifPresent(step -> {
                Object earlier = event.getMetadata() != null
                        ? event.getMetadata().get(AgentContainmentService.CONTAINMENT) : null;
                event.addMetadata(AgentContainmentService.CONTAINMENT,
                        earlier != null && !earlier.toString().isBlank() ? earlier + "; " + step : step);
            });
        } catch (RuntimeException e) {
            log.error("[SecurityDecisionEnforcementHandler] Agent scope narrowing failed: eventId={}",
                    event.getEventId(), e);
        }
    }

    /**
     * The key the request's decision is stored under. An agent acting for a person and a console
     * session keep their decisions apart from the person of that name; everyone else keeps the user ID's key.
     */
    private static String decisionKey(SecurityEvent event, String userId) {
        if (userId == null || userId.isBlank()) {
            return userId;
        }
        ZeroTrustSubject subject = ZeroTrustSubject.of(event);
        return subject != null && (subject.delegatedAgent() || subject.console()) ? subject.storageKey()
                : ZeroTrustUserKey.person(userId);
    }

    private void handleBlockDecision(String userId, SecurityEvent event, ProcessingResult result) {
        String requestId = resolveRequestId(event);
        String reasoning = result.getReasoning() != null ? result.getReasoning() : "";

        requireCurrentProcessingOwner(event);
        actionRedisRepository.setBlockedFlag(userId);

        requireCurrentProcessingOwner(event);
        // Signalled before the block is recorded, so responses in flight are cut first; a failed publication is
        // rethrown once the block is recorded, so the record never depends on the signal.
        RuntimeException publicationFailure = null;
        if (blockingDecisionRegistry != null) {
            try {
                blockingDecisionRegistry.registerBlockAndAwait(userId);
            } catch (RuntimeException e) {
                publicationFailure = e;
            }
        }

        try {
            requireCurrentProcessingOwner(event);
        } catch (IllegalStateException e) {
            if (publicationFailure != null) {
                e.addSuppressed(publicationFailure);
            }
            throw e;
        }
        // An agent is no blocked person; its block stays under its own key, and its stop and
        // release are the agent's (the console's agent stops), not the people's block list.
        ZeroTrustSubject subject = ZeroTrustSubject.of(event);
        // An agent's block stops that agent only: its delegation and tokens, and its accountable
        // person is told. The steps reach the decision record.
        if (agentContainment != null && subject != null && subject.agentId() != null) {
            try {
                List<String> steps = agentContainment.onBlock(event, reasoning);
                if (!steps.isEmpty()) {
                    event.addMetadata(AgentContainmentService.CONTAINMENT, String.join("; ", steps));
                }
            } catch (RuntimeException e) {
                log.error("[SecurityDecisionEnforcementHandler] Agent containment failed: userId={}", userId, e);
            }
        }
        if (blockedUserRecorder != null && (subject == null || subject.agentId() == null)) {
            try {
                // The block keeps the request's tenant for the release's learning, and the decision's audit
                // scores for the block list.
                Object tenant = event.getMetadata() != null ? event.getMetadata().get("tenantId") : null;
                String tenantId = tenant != null && !tenant.toString().isBlank() ? tenant.toString().trim() : null;
                blockedUserRecorder.recordBlock(requestId, userId, event.getUserName(), result.getAction(),
                        reasoning, event.getSourceIp(), event.getUserAgent(), tenantId,
                        AuditingHandler.auditRiskScore(result), AuditingHandler.auditConfidence(result));
            } catch (Exception ex) {
                log.error("[SecurityDecisionEnforcementHandler] Failed to record block to DB: userId={}", userId, ex);
            }
        }
        if (publicationFailure != null) {
            throw publicationFailure;
        }
    }

    private void learnFromResult(String userId, SecurityEvent event, ProcessingResult result) {
        if (securityLearningService == null) {
            return;
        }
        if (userId == null || userId.isBlank() || result.getAction() == null) {
            return;
        }

        try {
            SecurityDecision decision = buildSecurityDecision(result);
            securityLearningService.learnBaselineOnly(userId, decision, event);
        } catch (Exception e) {
            log.error("[SecurityDecisionEnforcementHandler] Baseline learning failed (non-critical): userId={}", userId, e);
        }
    }

    private SecurityDecision buildSecurityDecision(ProcessingResult result) {
        ZeroTrustAction proposedAction;
        ZeroTrustAction enforcedAction;
        String reasoningPrefix;
        String action = result.getAction();
        String proposed = result.getProposedAction();

        if (proposed != null && !proposed.isBlank()) {
            reasoningPrefix = "AI Native Decision: ";
            proposedAction = ZeroTrustAction.fromString(proposed);
            enforcedAction = action != null && !action.isBlank()
                    ? ZeroTrustAction.fromString(action)
                    : proposedAction;
        } else if (action != null && !action.isBlank()) {
            reasoningPrefix = "AI Native Decision: ";
            proposedAction = ZeroTrustAction.fromString(action);
            enforcedAction = proposedAction;
        } else {
            proposedAction = ZeroTrustAction.ESCALATE;
            enforcedAction = ZeroTrustAction.ESCALATE;
            reasoningPrefix = "AI Analysis Incomplete: ";
        }

        List<String> indicators = result.getThreatIndicators() != null
                ? new ArrayList<>(result.getThreatIndicators()) : new ArrayList<>();
        List<String> mitigationActions = result.getRecommendedActions() != null
                ? new ArrayList<>(result.getRecommendedActions()) : new ArrayList<>();

        return SecurityDecision.builder()
                .action(proposedAction)
                .autonomousAction(enforcedAction)
                .llmDecisionPresent(result.getLlmDecisionPresent())
                .technicalFallbackApplied(result.getTechnicalFallbackApplied())
                .technicalFallbackCategory(result.getTechnicalFallbackCategory())
                .technicalFallbackReason(result.getTechnicalFallbackReason())
                .technicalFallbackAction(result.getTechnicalFallbackAction())
                .responseActionFallbackApplied(result.getResponseActionFallbackApplied())
                .responseActionFallbackCategory(result.getResponseActionFallbackCategory())
                .responseActionFallbackReason(result.getResponseActionFallbackReason())
                .responseActionFallbackAction(result.getResponseActionFallbackAction())
                .confidence(result.getConfidence())
                .llmAuditConfidence(result.resolveAuditConfidence())
                .iocIndicators(indicators)
                .mitigationActions(mitigationActions)
                .reasoning(reasoningPrefix + firstNonBlank(result.getReasoning(), "No additional reasoning"))
                .llmReasoning(result.getLlmReasoning())
                .autonomyConstraintApplied(result.getAutonomyConstraintApplied())
                .autonomyConstraintReasons(result.getAutonomyConstraintReasons())
                .autonomyConstraintSummary(result.getAutonomyConstraintSummary())
                .autonomyConstraintPolicy(result.getAutonomyConstraintPolicy())
                .autonomyConstraintSource(result.getAutonomyConstraintSource())
                .autonomyConstraintVersion(result.getAutonomyConstraintVersion())
                .fieldProvenance(result.getFieldProvenance())
                .build();
    }

    private String summarizeReasoning(String reasoning) {
        if (reasoning == null) {
            return null;
        }
        String normalized = reasoning.replaceAll("\\s+", " ").trim();
        if (normalized.isEmpty()) {
            return null;
        }
        return normalized.length() > 280 ? normalized.substring(0, 280) : normalized;
    }

    private String firstNonBlank(String value, String fallback) {
        return value != null && !value.isBlank() ? value : fallback;
    }

    private String resolveRequestId(SecurityEvent event) {
        if (event != null && event.getMetadata() != null) {
            Object requestId = event.getMetadata().get("requestId");
            if (requestId != null && !requestId.toString().isBlank()) {
                return requestId.toString();
            }
            Object correlationId = event.getMetadata().get("correlationId");
            if (correlationId != null && !correlationId.toString().isBlank()) {
                return correlationId.toString();
            }
        }
        return UUID.randomUUID().toString();
    }

    private String resolveContextBindingHash(SecurityEvent event) {
        if (event != null && event.getMetadata() != null) {
            Object existing = event.getMetadata().get("contextBindingHash");
            if (existing != null && !existing.toString().isBlank()) {
                return existing.toString();
            }
        }
        return SessionFingerprintUtil.generateContextBindingHash(
                event.getSessionId(), event.getSourceIp(), event.getUserAgent());
    }

    private void putIfPresent(Map<String, Object> fields, String key, Object value) {
        if (value != null) {
            fields.put(key, value);
        }
    }

    private boolean isEnforcementSuppressed(SecurityEvent event) {
        return isEnforcementDisabled() || isEventShadowBoundary(event) || discardsAsOfADeletedAccount(event);
    }

    /**
     * Whether the request's account was deleted after the engine took the request in: its analysis outlived the
     * purge of the account, so its result is observed as a shadow decision and writes nothing a later account of the
     * same name would inherit (the action in force, the block, the held requests, what is learned). The discarded
     * result is counted.
     */
    private boolean discardsAsOfADeletedAccount(SecurityEvent event) {
        DeletedAccountWriteFence fence = deletedAccountWriteFence;
        return fence != null && event != null
                && fence.discards(DeletedAccountWriteFence.ENFORCEMENT, event.getUserId(), fence.takenInAt(event));
    }

    private boolean isOfADeletedAccount(SecurityEvent event) {
        DeletedAccountWriteFence fence = deletedAccountWriteFence;
        return fence != null && event != null && fence.fenced(event.getUserId(), fence.takenInAt(event));
    }

    private boolean isEventShadowBoundary(SecurityEvent event) {
        String decisionBoundaryMode = metadataText(event, "decisionBoundaryMode");
        return "SHADOW".equalsIgnoreCase(decisionBoundaryMode);
    }

    private String resolveSuppressionReason(SecurityEvent event) {
        if (isEventShadowBoundary(event)) {
            return "EVENT_SHADOW";
        }
        if (isEnforcementDisabled()) {
            return "GLOBAL_SHADOW";
        }
        if (isOfADeletedAccount(event)) {
            return "ACCOUNT_DELETED";
        }
        return "NONE";
    }

    /**
     * What the store did with the decision goes to its row once it is known (the row is written
     * before the store). The row's id travels on the event only from the write to here.
     */
    private void recordConsoleEnforcement(SecurityEvent event, Enforcement enforcement) {
        Object observationId = event.getMetadata() != null ? event.getMetadata().remove(CONSOLE_OBSERVATION_ID) : null;
        if (observationId == null || enforcement == null) {
            return;
        }
        try {
            AiSecurityDecisionObservationWriter writer = aiSecurityDecisionObservationWriterSupplier.get();
            if (writer != null) {
                writer.recordEnforcement(observationId.toString(),
                        enforcement == Enforcement.NOT_OWNER ? "DISCARDED" : enforcement.name());
            }
        } catch (Exception ex) {
            log.error("[SecurityDecisionEnforcementHandler] Failed to record the enforcement of observation {}",
                    observationId, ex);
        }
    }

    private String recordAiSecurityDecisionObservation(
            SecurityEvent event,
            ProcessingResult result,
            ZeroTrustAction enforcedAction) {
        if (event == null) {
            return null;
        }
        try {
            AiSecurityDecisionObservationWriter writer = aiSecurityDecisionObservationWriterSupplier.get();
            if (writer == null) {
                return null;
            }
            return writer.recordDecision(event, result, enforcedAction);
        } catch (Exception ex) {
            log.error("[SecurityDecisionEnforcementHandler] Failed to record AI security decision observation: eventId={}",
                    event.getEventId(), ex);
            return null;
        }
    }

    private void retainUnauditedDecision(
            ZeroTrustActionRepository pendingStore,
            String userId,
            SecurityEvent event,
            ProcessingResult result,
            ZeroTrustAction ztAction,
            String contextBindingHash) {
        Duration cooldown = auditFailureCooldown();
        event.addMetadata(AUDIT_PENDING_PROCESSING_RESULT, result);
        event.addMetadata(DECISION_AUDIT_PENDING, true);
        event.addMetadata(DECISION_AUDIT_PENDING_AT, System.currentTimeMillis());
        event.addMetadata(SecurityPlaneAgent.PROCESSING_FAILURE_REPORTED, true);
        try {
            pendingStore.markDecisionAuditPending(userId, contextBindingHash, cooldown);
        } catch (Exception ex) {
            log.error("[SecurityDecisionEnforcementHandler] Failed to mark decision audit pending: userId={}", userId, ex);
        }
        long suppressed = observationFailureLogThrottle.tryAcquire();
        if (suppressed != ErrorLogThrottle.SUPPRESSED) {
            log.error("[SecurityDecisionEnforcementHandler] Final decision was not enforced because its observation "
                            + "could not be persisted ({}). The runtime action stays PENDING_ANALYSIS, the decision is kept "
                            + "for retries of the same event and new analysis for the actor context is suspended for {}ms. "
                            + "userId={}, eventId={}, action={}, similarFailuresSinceLastReport={}",
                    observationFailureCause(), cooldown.toMillis(), userId, event.getEventId(), ztAction, suppressed);
        }
    }

    private void releaseDecisionAuditPending(ZeroTrustActionRepository pendingStore, String userId, String contextBindingHash,
                                             SecurityEvent event) {
        if (event != null && event.getMetadata() != null && event.getMetadata().containsKey(AUDIT_PENDING_PROCESSING_RESULT)) {
            event.getMetadata().remove(AUDIT_PENDING_PROCESSING_RESULT);
            event.addMetadata(DECISION_AUDIT_PENDING, false);
        }
        try {
            pendingStore.clearDecisionAuditPending(userId, contextBindingHash);
        } catch (Exception ex) {
            log.error("[SecurityDecisionEnforcementHandler] Failed to clear decision audit pending marker: userId={}", userId, ex);
        }
    }

    private String observationFailureCause() {
        AiSecurityDecisionObservationWriter writer;
        try {
            writer = aiSecurityDecisionObservationWriterSupplier.get();
        } catch (Exception ex) {
            return "decision observation writer is unavailable: " + ex.getMessage();
        }
        if (writer == null) {
            return "no AiSecurityDecisionObservationWriter bean is available";
        }
        if (!writer.isStoreConfigured()) {
            return "the contexaJdbcTemplate decision observation store is not configured";
        }
        return "writing to ctxa_ai_security_decision_observation failed";
    }

    private Duration auditFailureCooldown() {
        if (securityZeroTrustProperties == null || securityZeroTrustProperties.getAnalysis() == null) {
            return DEFAULT_AUDIT_FAILURE_COOLDOWN;
        }
        return Duration.ofMillis(Math.max(0L, securityZeroTrustProperties.getAnalysis().getAuditFailureCooldownMs()));
    }

    private boolean isCurrentProcessingOwner(SecurityEvent event) {
        if (SecurityEventProcessor.hasProcessingDeadlineExceeded(event)) {
            return false;
        }
        String identity = metadataText(event, SecurityPlaneAgent.EVENT_PROCESSING_IDENTITY);
        String ownerToken = metadataText(event, SecurityPlaneAgent.EVENT_PROCESSING_OWNER_TOKEN);
        if (identity == null && ownerToken == null) {
            return true;
        }
        return securityContextDataStore != null
                && identity != null
                && ownerToken != null
                && securityContextDataStore.isEventProcessingOwner(identity, ownerToken);
    }

    private void markStaleResultDiscarded(SecurityEvent event) {
        if (event != null) {
            event.addMetadata("staleProcessingResultDiscarded", true);
            event.addMetadata("staleProcessingResultDiscardedAt", System.currentTimeMillis());
        }
    }

    private String metadataText(SecurityEvent event, String key) {
        if (event == null || event.getMetadata() == null || key == null) {
            return null;
        }
        Object value = event.getMetadata().get(key);
        if (value == null) {
            return null;
        }
        String text = value.toString().trim();
        return text.isBlank() ? null : text;
    }

    @Override
    public boolean canHandle(SecurityEventContext context) {
        if (context == null || context.getSecurityEvent() == null) {
            return false;
        }
        return context.getMetadata() != null
                && context.getMetadata().get("processingResult") instanceof ProcessingResult
                || SecurityEventHandler.super.canHandle(context);
    }

    @Override
    public String getName() {
        return "SecurityDecisionEnforcementHandler";
    }

    @Override
    public int getOrder() {
        return 55;
    }

    private static final class UnauditedFinalDecisionException extends IllegalStateException {
        private UnauditedFinalDecisionException() {
            super("Final observation must be persisted before runtime action");
        }
    }
}
