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
package io.contexa.contexacore.autonomous.service;

import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.bridge.AgentConfirmationFacts;
import io.contexa.contexacore.autonomous.context.collector.ContextObservationRecorder;
import io.contexa.contexacore.autonomous.context.collector.DefaultSessionNarrativeCollector;
import io.contexa.contexacore.autonomous.context.collector.SessionNarrativeCollector;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustSpringEvent;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.autonomous.event.support.ZeroTrustSecurityEventConverter;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.store.SessionDecisionRecord;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustCoverageCounter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;
import org.springframework.security.core.Authentication;

import java.util.Map;

/**
 * Keeps a request that reached no analysis as a fact of its session. A request answered by the decision
 * already in force for the user (an ALLOW still valid, a stored restriction, the request sent again after a passed
 * step-up) is not analysed, yet it is part of what the session did: later decisions read the session's narrative and
 * its decision history, and count what the session already exported under an approval from its allowed decisions.
 * The request's narrative step and its line in the session's decision history are recorded under the action applied
 * to it, once per request. It is not learned: the usual behaviour and the role scope learn from analysed requests.
 * The one exception is a request a web filter stopped under a CHALLENGE and sent again after the user passed the
 * step-up: sent again, it is the verified user's request with its own facts, so the first one is learned as the
 * challenged request is. A request a web filter stops under the decision in force reaches no protected
 * method; it is recorded as the request it is.
 */
@Slf4j
public class UnanalysedRequestRecorder {

    private final SessionNarrativeCollector sessionNarrativeCollector;
    private final ContextObservationRecorder recorder;
    private final SecurityZeroTrustProperties securityZeroTrustProperties;
    private final ZeroTrustEventPublisher zeroTrustEventPublisher;
    private final SessionRecordingLine recordingLine;
    private VerificationLearningService verificationLearningService;
    private ZeroTrustActionRepository actionRepository;
    private ZeroTrustCoverageCounter coverageCounter;

    /** The records are made on the thread that asks for them. */
    public UnanalysedRequestRecorder(SessionNarrativeCollector sessionNarrativeCollector,
                                     ContextObservationRecorder recorder,
                                     @Nullable SecurityZeroTrustProperties securityZeroTrustProperties,
                                     @Nullable ZeroTrustEventPublisher zeroTrustEventPublisher) {
        this(sessionNarrativeCollector, recorder, securityZeroTrustProperties, zeroTrustEventPublisher, null);
    }

    /**
     * @param recordingLine where the records of the requests a thread of a request asks for are made, off that thread;
     *                      null to make them on it
     */
    public UnanalysedRequestRecorder(SessionNarrativeCollector sessionNarrativeCollector,
                                     ContextObservationRecorder recorder,
                                     @Nullable SecurityZeroTrustProperties securityZeroTrustProperties,
                                     @Nullable ZeroTrustEventPublisher zeroTrustEventPublisher,
                                     @Nullable SessionRecordingLine recordingLine) {
        this.sessionNarrativeCollector = sessionNarrativeCollector;
        this.recorder = recorder;
        this.securityZeroTrustProperties = securityZeroTrustProperties;
        this.zeroTrustEventPublisher = zeroTrustEventPublisher;
        this.recordingLine = recordingLine;
    }

    /**
     * Learns the first request sent again, after a passed step-up, of the requests a web filter stopped under the
     * challenge.
     */
    public void setVerificationLearningService(VerificationLearningService verificationLearningService) {
        this.verificationLearningService = verificationLearningService;
    }

    /**
     * Supplies the action repository so requests whose current-state Redis round-trip already proved no
     * {@code @verified} stopped requests exist skip the redundant resend-learning Redis check.
     */
    public void setActionRepository(@Nullable ZeroTrustActionRepository actionRepository) {
        this.actionRepository = actionRepository;
    }

    /** Counts the requests a web filter stops under the decision in force. */
    public void setCoverageCounter(@Nullable ZeroTrustCoverageCounter coverageCounter) {
        this.coverageCounter = coverageCounter;
    }

    /**
     * Records the current request of an authenticated user that a web filter stopped under the action in force (a
     * stored CHALLENGE, BLOCK or ESCALATE): it reached no protected method and no analysis, yet the session made it.
     */
    public void recordRequest(Authentication authentication, ZeroTrustAction action) {
        if (authentication != null && coverageCounter != null) {
            coverageCounter.stoppedInForce(action);
        }
        if (authentication == null || zeroTrustEventPublisher == null || action == null
                || action == ZeroTrustAction.PENDING_ANALYSIS) {
            return;
        }
        try {
            ZeroTrustSpringEvent event = zeroTrustEventPublisher.buildRequestAuthorizationEvent(authentication, false,
                    action.name());
            record(event, action);
            if (event != null && action == ZeroTrustAction.CHALLENGE && verificationLearningService != null) {
                // The step-up the challenge asks for verifies this request too.
                verificationLearningService.holdStopped(ZeroTrustSecurityEventConverter.convert(event));
            }
        } catch (RuntimeException e) {
            log.error("Failed to record a request a filter stopped: userId={}", authentication.getName(), e);
        }
    }

    /**
     * Records the event's request under the action applied to it. A pending action means no decision is in force: the
     * request goes to analysis, which records it. The request has been answered by the decision in force and the record
     * only feeds the decisions that come later, so with a recording line it is made off the thread of the request, after
     * the records of its session that were asked for before it.
     */
    public void record(ZeroTrustSpringEvent event, ZeroTrustAction action) {
        if (event == null || action == null || action == ZeroTrustAction.PENDING_ANALYSIS) {
            return;
        }
        SecurityEvent securityEvent = ZeroTrustSecurityEventConverter.convert(event);
        boolean enforced = enforced(event);
        boolean counted = counted();
        boolean skipResentCheck = shouldSkipResentCheck(securityEvent, action, enforced);
        if (recordingLine == null) {
            record(securityEvent, action, counted, enforced, skipResentCheck);
            return;
        }
        String session = securityEvent.getSessionId() != null ? securityEvent.getSessionId() : securityEvent.getUserId();
        recordingLine.run(session, () -> record(securityEvent, action, counted, enforced, skipResentCheck));
    }

    /**
     * The same for an event that is already a security event: an agent's event that waited in the queue of its
     * session and was answered by the decision in force when its turn came.
     */
    public void recordQueued(SecurityEvent securityEvent, ZeroTrustAction action) {
        if (securityEvent == null || action == null || action == ZeroTrustAction.PENDING_ANALYSIS) {
            return;
        }
        Object boundary = securityEvent.getMetadata() != null ? securityEvent.getMetadata().get("decisionBoundaryMode") : null;
        boolean enforced = (securityZeroTrustProperties == null || securityZeroTrustProperties.isEnforcementEnabled())
                && (boundary == null || !"SHADOW".equalsIgnoreCase(boundary.toString().trim()));
        boolean counted = counted();
        if (recordingLine == null) {
            record(securityEvent, action, counted, enforced, false);
            return;
        }
        String session = securityEvent.getSessionId() != null ? securityEvent.getSessionId() : securityEvent.getUserId();
        recordingLine.run(session, () -> record(securityEvent, action, counted, enforced, false));
    }

    /**
     * Whether the answer counts as ENFORCE's does: an ALLOW answered by the decision in force is part of the user's usual
     * behaviour in SHADOW as much as in ENFORCE, or the statistics of a trial in SHADOW would not be those of ENFORCE.
     * What only a restriction that was enforced has to say (the request sent again after a passed step-up) is {@code enforced}.
     */
    private boolean counted() {
        return securityZeroTrustProperties == null || securityZeroTrustProperties.allowsLlmAnalysis();
    }

    private boolean shouldSkipResentCheck(SecurityEvent securityEvent, ZeroTrustAction action, boolean enforced) {
        if (action != ZeroTrustAction.ALLOW || !enforced || verificationLearningService == null
                || actionRepository == null || securityEvent == null) {
            return false;
        }
        String userId = securityEvent.getUserId();
        if (userId == null || userId.isBlank()) {
            return false;
        }
        return Boolean.FALSE.equals(actionRepository.hasVerifiedStoppedRequestsInCurrentRequest(userId.trim()));
    }

    private void record(SecurityEvent securityEvent, ZeroTrustAction action, boolean counted, boolean enforced,
                        boolean skipResentCheck) {
        try {
            if (recorder.committed(securityEvent)) {
                return;
            }
            if (ranConfirmed(securityEvent, action)) {
                securityEvent.addMetadata(SessionDecisionRecord.CONFIRMED_RUN_KEY, true);
            }
            commit(securityEvent, action, counted);
            if (!skipResentCheck && action == ZeroTrustAction.ALLOW && enforced && verificationLearningService != null) {
                // The first request sent again, after the passed step-up, of those a filter stopped under the
                // challenge is learned; any other request answered by the ALLOW in force is not.
                verificationLearningService.learnResent(securityEvent);
            }
        } catch (RuntimeException e) {
            log.error("Failed to record a request that was not analysed: userId={}", securityEvent.getUserId(), e);
        }
    }

    /**
     * Whether an agent's request ran because the person accountable for the agent confirmed it. Checked before its method
     * ran, it is recorded as allowed; recorded after it ran, under the challenge still in force for the agent. What comes
     * after it in the session reads in both cases that it was confirmed.
     */
    private static boolean ranConfirmed(SecurityEvent securityEvent, ZeroTrustAction action) {
        Map<String, Object> metadata = securityEvent.getMetadata();
        if (metadata == null || metadata.get(AgentConfirmationFacts.ID) == null) {
            return false;
        }
        boolean ran = !ZeroTrustEventPublisher.METHOD_NOT_RUN.equals(metadata.get("methodExecutionOutcome"));
        return action == ZeroTrustAction.ALLOW || (action == ZeroTrustAction.CHALLENGE && ran);
    }

    /**
     * Records a request that passed before its verdict was in: the engine let it through, so it is part of what
     * the session did, and it stands in the session as an allowed request. It is never learned, whatever the verdict
     * that follows: nothing yet says that what it did is the user's usual behaviour.
     */
    public void recordPassed(ZeroTrustSpringEvent event) {
        if (event != null) {
            recordPassed(ZeroTrustSecurityEventConverter.convert(event));
        }
    }

    /** The same for an event that is already a security event: a request past the user's share of the analysis. */
    public void recordPassed(SecurityEvent securityEvent) {
        if (securityEvent == null) {
            return;
        }
        if (recordingLine == null) {
            recordPassedNow(securityEvent);
            return;
        }
        String session = securityEvent.getSessionId() != null ? securityEvent.getSessionId() : securityEvent.getUserId();
        recordingLine.run(session, () -> recordPassedNow(securityEvent));
    }

    private void recordPassedNow(SecurityEvent securityEvent) {
        try {
            if (recorder.committed(securityEvent)) {
                return;
            }
            commit(securityEvent, ZeroTrustAction.ALLOW, false);
        } catch (RuntimeException e) {
            log.error("Failed to record a request that passed before its verdict: userId={}", securityEvent.getUserId(), e);
        }
    }

    /**
     * Records the request in its session. Nothing resolves a request no analysis reaches again, so only its
     * committed mark stays; an analysis of the same request that is still running keeps what it staged.
     */
    private void commit(SecurityEvent securityEvent, ZeroTrustAction action, boolean enforced) {
        if (sessionNarrativeCollector instanceof DefaultSessionNarrativeCollector defaultCollector
                && recorder.commitUnanalysed(securityEvent,
                        store -> defaultCollector.recordUnanalysedDirect(securityEvent, store, action.name()))) {
            return;
        }
        boolean analysing = recorder.staged(securityEvent);
        if (sessionNarrativeCollector instanceof DefaultSessionNarrativeCollector defaultCollector) {
            defaultCollector.stageForCommitOnly(securityEvent);
        } else {
            sessionNarrativeCollector.collect(securityEvent);
        }
        recorder.commit(securityEvent, action.name(), enforced);
        if (!analysing) {
            recorder.release(securityEvent);
        }
    }

    /** Whether the action in force is enforced on the request, as the enforcement of an analysed decision is. */
    private boolean enforced(ZeroTrustSpringEvent event) {
        if (securityZeroTrustProperties != null && !securityZeroTrustProperties.isEnforcementEnabled()) {
            return false;
        }
        Object boundary = event.getPayloadValue("decisionBoundaryMode");
        return boundary == null || !"SHADOW".equalsIgnoreCase(boundary.toString().trim());
    }
}
