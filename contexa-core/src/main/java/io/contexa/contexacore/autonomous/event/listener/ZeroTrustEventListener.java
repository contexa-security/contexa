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
package io.contexa.contexacore.autonomous.event.listener;

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.context.support.SecuritySemanticNormalizer;
import io.contexa.contexacore.autonomous.event.SecurityEventPublisher;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustSpringEvent;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.service.UnanalysedRequestRecorder;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustCoverageCounter;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.event.EventListener;


@Slf4j
public class ZeroTrustEventListener {

    private static final Set<String> HIGH_RISK_ACTIONS = Set.of("DELETE", "EXPORT");
    private static final Set<String> READ_ACTIONS = Set.of("READ", "GET", "HEAD", "LIST", "VIEW", "SEARCH");
    private static final Set<String> MUTATION_ACTIONS = Set.of("WRITE", "UPDATE", "CREATE", "MODIFY", "PUT", "PATCH");

    private final SecurityEventPublisher securityEventPublisher;
    private final ZeroTrustActionRepository actionRepository;
    private final SecurityZeroTrustProperties securityZeroTrustProperties;
    private UnanalysedRequestRecorder unanalysedRequestRecorder;
    private ZeroTrustCoverageCounter coverageCounter;

    public ZeroTrustEventListener(
            SecurityEventPublisher securityEventPublisher,
            ZeroTrustActionRepository actionRepository,
            SecurityZeroTrustProperties securityZeroTrustProperties) {
        this.securityEventPublisher = securityEventPublisher;
        this.actionRepository = actionRepository;
        this.securityZeroTrustProperties = securityZeroTrustProperties;
    }

    public void setUnanalysedRequestRecorder(UnanalysedRequestRecorder unanalysedRequestRecorder) {
        this.unanalysedRequestRecorder = unanalysedRequestRecorder;
    }

    /** Counts the protected calls the decision in force settles here; null counts none. */
    public void setCoverageCounter(ZeroTrustCoverageCounter coverageCounter) {
        this.coverageCounter = coverageCounter;
    }

    @EventListener
    public void handleZeroTrustEvent(ZeroTrustSpringEvent event) {
        long startTime = System.currentTimeMillis();

        try {
            // As at a protected method, a mode that allows no analysis sends nothing to it: every event ends in a model call.
            if (!securityZeroTrustProperties.allowsLlmAnalysis()) {
                return;
            }

            switch (event.getCategory()) {
                case AUTHENTICATION:
                    processAuthenticationEvent(event);
                    break;
                case AUTHORIZATION:
                    processAuthorizationEvent(event);
                    break;
                case SESSION:
                    processSessionEvent(event);
                    break;
                case THREAT:
                    processThreatEvent(event);
                    break;
                case CUSTOM:
                    processCustomEvent(event);
                    break;
                default:
                    log.error("[ZeroTrustEventListener] Unhandled event category: {}", event.getCategory());
            }

        } catch (Exception e) {
            long duration = System.currentTimeMillis() - startTime;
            log.error("[ZeroTrustEventListener] Failed to process event - category: {}, type: {}, duration: {}ms",
                    event.getCategory(), event.getEventType(), duration, e);
        }
    }

    public boolean shouldPublishAuthorizationEvent(ZeroTrustSpringEvent event) {
        if (event == null) {
            return false;
        }
        if (event.getCategory() != null && event.getCategory().name().equals("AUTHORIZATION")) {
            return !shouldSkipPublishing(event, generateAuthorizationContextBindingHash(event), true);
        }
        return true;
    }

    /**
     * Whether a synchronous {@code @Protectable} request is analysed. Unlike an asynchronous one, an ALLOW in force
     * for its session does not answer it: the application protected the operation synchronously so that it is decided
     * before it runs, and an ALLOW of an earlier request of the session (a document read seconds before) says nothing
     * about it. A business agent sends its requests seconds apart, inside an ALLOW's validity. A restriction in force (BLOCK, CHALLENGE, ESCALATE) still answers it, as does a decision of
     * the same context that waits for its audit record.
     */
    public boolean shouldPublishSynchronousAuthorizationEvent(ZeroTrustSpringEvent event) {
        if (event == null) {
            return false;
        }
        if (event.getCategory() != null && event.getCategory().name().equals("AUTHORIZATION")) {
            return !shouldSkipPublishing(event, generateAuthorizationContextBindingHash(event), false);
        }
        return true;
    }

    public String generateAuthorizationContextBindingHash(ZeroTrustSpringEvent event) {
        if (event == null) {
            return null;
        }
        Object existing = event.getPayloadValue("contextBindingHash");
        if (existing != null && !existing.toString().isBlank()) {
            return existing.toString();
        }
        return SessionFingerprintUtil.generateContextBindingHash(
                event.getSessionId(),
                event.getClientIp(),
                event.getUserAgent()
        );
    }

    /**
     * A person's sign-in is not sent to the analysis. It is no resource the person asked for: the first call to a protected
     * resource is decided by the model with that resource, its authorization and the person's context in front of it, and
     * a sign-in only added a model call for every person who signed in, the person who then asked for nothing among them.
     * The event itself still reaches the other listeners of the Spring event (the agent registry's sightings). The other
     * events of an authentication (a second factor, a failure) go on as they did.
     */
    private void processAuthenticationEvent(ZeroTrustSpringEvent event) {
        if (ZeroTrustSpringEvent.TYPE_AUTHENTICATION_SUCCESS.equals(event.getEventType())) {
            return;
        }
        event.ensureStoredSecurityContext();
        securityEventPublisher.publishGenericSecurityEvent(event);
    }

    private void processAuthorizationEvent(ZeroTrustSpringEvent event) {
        SkipCheck skip = evaluateSkip(event, generateAuthorizationContextBindingHash(event), true);
        if (skip != null) {
            log.info("[Contexa][Protectable] Reused active decision without new LLM call: user={}, resource={}, activeAction={}, reason={}",
                    decisionKey(event), event.getResource(), skip.currentAction(), skip.reason());
            recordUnanalysed(event, skip.currentAction());
            ZeroTrustCoverageCounter counter = coverageCounter;
            if (counter != null) {
                counter.settled(skip.reason(), skip.currentAction());
            }
            return;
        }
        event.ensureStoredSecurityContext();
        securityEventPublisher.publishGenericSecurityEvent(event);
    }

    /**
     * The key the request's decision is read under: an agent acting for a person reads its own
     * decisions, everyone else the user ID's.
     */
    private static String decisionKey(ZeroTrustSpringEvent event) {
        ZeroTrustSubject subject = ZeroTrustSubject.ofFacts(event.getUserId(), event.getPayload());
        return subject != null ? subject.storageKey() : event.getUserId();
    }

    /** A request answered by the decision in force reaches no analysis; its session still keeps it. */
    private void recordUnanalysed(ZeroTrustSpringEvent event, ZeroTrustAction currentAction) {
        String userId = decisionKey(event);
        if (unanalysedRequestRecorder == null || userId == null || userId.isBlank()) {
            return;
        }
        try {
            ZeroTrustAction action = currentAction != null
                    ? currentAction
                    : actionRepository.getCurrentAction(userId, generateAuthorizationContextBindingHash(event));
            unanalysedRequestRecorder.record(event, action);
        } catch (Exception e) {
            log.error("[ZeroTrustEventListener] Failed to record a request that was not analysed: userId={}", userId, e);
        }
    }

    private void processSessionEvent(ZeroTrustSpringEvent event) {
        securityEventPublisher.publishGenericSecurityEvent(event);
    }

    private void processThreatEvent(ZeroTrustSpringEvent event) {
        securityEventPublisher.publishGenericSecurityEvent(event);
    }

    private void processCustomEvent(ZeroTrustSpringEvent event) {
        securityEventPublisher.publishGenericSecurityEvent(event);
    }

    /**
     * Whether the request is answered by the decision in force instead of an analysis.
     *
     * @param allowAnswers whether an ALLOW in force answers the request without analysis
     */
    private boolean shouldSkipPublishing(ZeroTrustSpringEvent event, String contextBindingHash, boolean allowAnswers) {
        return evaluateSkip(event, contextBindingHash, allowAnswers) != null;
    }

    private record SkipCheck(String reason, ZeroTrustAction currentAction) {
    }

    /**
     * Why the request is not analysed: {@link ZeroTrustCoverageCounter#REUSED_OUTCOME} when the decision in force
     * answers it, {@link ZeroTrustCoverageCounter#DECISION_AUDIT_PENDING} when a decision of its context waits for its
     * audit record; null when it is analysed.
     */
    private SkipCheck evaluateSkip(ZeroTrustSpringEvent event, String contextBindingHash, boolean allowAnswers) {
        String key = decisionKey(event);
        if (key == null || key.isBlank()) {
            return null;
        }
        boolean effectiveAllowAnswers = allowAnswers && !requiresFreshAnalysisForHighRiskAsync(event);

        try {
            // Read through the request's subject, so that an agent acting for a person is also answered by the
            // person's BLOCK; otherwise a synchronous request of the agent would be analysed in place and let through
            // while the person is blocked.
            ZeroTrustSubject subject = ZeroTrustSubject.ofFacts(event.getUserId(), event.getPayload());
            ZeroTrustAction currentAction = subject != null
                    ? subject.currentAction(actionRepository, contextBindingHash)
                    : actionRepository.getCurrentAction(key, contextBindingHash);
            if (currentAction != ZeroTrustAction.PENDING_ANALYSIS
                    && (effectiveAllowAnswers || currentAction != ZeroTrustAction.ALLOW)) {
                return new SkipCheck(ZeroTrustCoverageCounter.REUSED_OUTCOME, currentAction);
            }
            // A decision for this actor context is waiting for its audit record; a new analysis
            // would only repeat the LLM call while the observation store keeps rejecting writes.
            return actionRepository.isDecisionAuditPending(key, contextBindingHash)
                    ? new SkipCheck(ZeroTrustCoverageCounter.DECISION_AUDIT_PENDING, currentAction) : null;
        } catch (Exception e) {
            log.error("[ZeroTrustEventListener] Failed to check skip condition: userId={}", key, e);
            return null;
        }
    }

    private boolean requiresFreshAnalysisForHighRiskAsync(ZeroTrustSpringEvent event) {
        if (event == null) {
            return false;
        }
        return requiresFreshAnalysisForHighRiskAsync(event.getPayload(), securityZeroTrustProperties);
    }

    /**
     * Prevents a prior session-level ALLOW (for example from a normal READ) from skipping full LLM analysis on a
     * high-risk asynchronous protected call (exportSensitive, privileged, CRITICAL sensitivity, DELETE, EXPORT).
     * Routine CONFIDENTIAL/SENSITIVE READ calls keep reusing the session ALLOW so cache hit rates remain intact.
     * Shared by both ingress publication ({@link ZeroTrustEventListener}) and consumer queue recheck.
     */
    public static boolean requiresFreshAnalysisForHighRiskAsync(
            Map<String, Object> payload,
            SecurityZeroTrustProperties securityZeroTrustProperties) {
        if (payload == null || payload.isEmpty()) {
            return false;
        }
        SecurityZeroTrustProperties.ProtectableSettings settings = securityZeroTrustProperties != null
                ? securityZeroTrustProperties.getProtectable() : null;
        boolean checkHighRisk = settings == null || settings.isBypassAllowReuseOnHighRiskAsync();
        boolean checkWrite = settings != null && settings.isBypassAllowReuseOnWrite();
        if (!checkHighRisk && !checkWrite) {
            return false;
        }
        if (checkHighRisk) {
            if (isTrueFlag(payload.get("exportSensitive"))
                    || isTrueFlag(payload.get("isExportSensitive"))
                    || isTrueFlag(payload.get("protectablePrivileged"))) {
                return true;
            }
            if (matchesAction(payload, HIGH_RISK_ACTIONS)) {
                return true;
            }
            String resourceClass = SecuritySemanticNormalizer.normalizeResourceClass(
                    payload.get("resourceClass"), payload.get("resourceSensitivity"), payload.get("sensitivity"));
            if ("CRITICAL".equals(resourceClass) && !isReadOnlyAction(payload)) {
                return true;
            }
        }
        return checkWrite && matchesAction(payload, MUTATION_ACTIONS);
    }

    private static boolean isReadOnlyAction(Map<String, Object> payload) {
        for (String key : new String[]{"protectableActionFamily", "currentActionFamily", "actionFamily"}) {
            Object raw = payload.get(key);
            if (raw != null && !raw.toString().isBlank()) {
                return READ_ACTIONS.contains(raw.toString().trim().toUpperCase(Locale.ROOT));
            }
        }
        Object httpMethod = payload.get("httpMethod");
        if (httpMethod == null) {
            httpMethod = payload.get("protectableHttpMethod");
        }
        return httpMethod != null && READ_ACTIONS.contains(httpMethod.toString().trim().toUpperCase(Locale.ROOT));
    }

    private static boolean matchesAction(Map<String, Object> payload, Set<String> targets) {
        for (String key : new String[]{"protectableActionFamily", "currentActionFamily", "actionFamily", "httpMethod", "protectableHttpMethod"}) {
            Object raw = payload.get(key);
            if (raw != null && targets.contains(raw.toString().trim().toUpperCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private static boolean isTrueFlag(Object raw) {
        if (raw instanceof Boolean value) {
            return value;
        }
        return raw != null && "true".equalsIgnoreCase(raw.toString().trim());
    }
}
