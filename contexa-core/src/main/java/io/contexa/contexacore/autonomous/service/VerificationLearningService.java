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
import io.contexa.contexacommon.domain.TruthValues;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.baseline.LearningSubject;
import io.contexa.contexacore.autonomous.context.collector.ProtectableWorkProfileCollector;
import io.contexa.contexacore.autonomous.context.support.LearnedBy;
import io.contexa.contexacore.autonomous.context.support.PastDeniedDecisions;
import io.contexa.contexacore.autonomous.context.support.PastRecordQuery;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.std.rag.constants.VectorDocumentMetadata;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.tiered.SecurityDecision;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;
import org.springframework.util.StringUtils;

import java.util.Collection;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Learns, once the user is verified, the request a restriction stopped. When the engine enforces CHALLENGE,
 * ESCALATE or BLOCK on an analysed request, the request's facts are kept. When the user then passes the step-up the
 * decision asked for, or an administrator releases the block with ALLOW, those facts are learned: the baseline and the
 * past records learn the request's own path, resource, action, size and time, and the work profile adds the request as
 * an observation at a reduced weight. A request without kept facts is not learned here.
 * <p>
 * The step-up says who the user is, not that the request was made: a request the decision stopped before it ran is not
 * learned by it. It is learned when it is sent again and let through, once and the same way, as is the first request
 * sent again of those a web filter stopped under the challenge.
 */
@Slf4j
public class VerificationLearningService {

    /** The metadata of a learned request that names how its user was verified. */
    public static final String VERIFIED_BY = "verifiedBy";
    /** The metadata of a learned request that gives the weight it is learned at. */
    public static final String VERIFICATION_WEIGHT = "verificationWeight";
    /** Before the confirmation id a stopped request's facts are kept by while its accountable person is asked. */
    private static final String CONFIRMATION_PREFIX = "confirmation:";
    /** The event metadata that says when a step-up was passed in the request's session, from its address and client. */
    private static final String VERIFIED_IN_CONTEXT = "challengeVerifiedInContextAt";
    static final String STEP_UP_REASONING ="Allowed after the user passed the step-up verification the decision "
            + "asked for; the request is learned at a reduced weight";
    private static final double DEFAULT_WEIGHT = 0.5;
    private static final Set<ZeroTrustAction> HELD = EnumSet.of(
            ZeroTrustAction.CHALLENGE, ZeroTrustAction.ESCALATE, ZeroTrustAction.BLOCK);

    private final SecurityContextDataStore dataStore;
    private final SecurityLearningService securityLearningService;
    private final ProtectableWorkProfileCollector workProfileCollector;
    private final SecurityZeroTrustProperties securityZeroTrustProperties;
    private LearningPromotionService learningPromotionService;
    private volatile PastRecordQuery pastRecordQuery;

    public VerificationLearningService(SecurityContextDataStore dataStore,
                                       @Nullable SecurityLearningService securityLearningService,
                                       @Nullable ProtectableWorkProfileCollector workProfileCollector,
                                       @Nullable SecurityZeroTrustProperties securityZeroTrustProperties) {
        this.dataStore = dataStore;
        this.securityLearningService = securityLearningService;
        this.workProfileCollector = workProfileCollector;
        this.securityZeroTrustProperties = securityZeroTrustProperties;
    }

    /** Promotes the held requests whose values a step-up on a request with them vouches for. */
    public void setLearningPromotionService(LearningPromotionService learningPromotionService) {
        this.learningPromotionService = learningPromotionService;
    }

    /** Where the outcome of a verification is written on the record of the decision it lifted. */
    public void setPastRecordQuery(PastRecordQuery pastRecordQuery) {
        this.pastRecordQuery = pastRecordQuery;
    }

    /** Keeps the facts of an analysed request the enforced action stops; any other action keeps nothing. */
    public void hold(SecurityEvent event, ZeroTrustAction action) {
        if (event == null || action == null || !HELD.contains(action) || !StringUtils.hasText(event.getUserId())
                || dataStore == null) {
            return;
        }
        String requestId = requestIdOf(event);
        if (requestId == null) {
            return;
        }
        try {
            dataStore.holdVerificationLearning(event.getUserId().trim(), requestId, HeldRequestRecords.encode(event));
        } catch (Exception e) {
            log.error("Failed to hold a stopped request for learning after verification: userId={}",
                    event.getUserId(), e);
        }
    }

    /** How the user was verified before the request is learned. */
    public enum Verification {
        /** The user passed the step-up the decision asked for. */
        STEP_UP,
        /** An administrator released the block with ALLOW. */
        ADMIN_RELEASE
    }

    /**
     * Takes, once, the facts kept for the user's request: the request as it was made, under a new event id, naming how
     * its user was verified and the weight it is learned at.
     */
    public Optional<SecurityEvent> take(String userId, String requestId, Verification verification) {
        Optional<SecurityEvent> held = takeHeld(userId, requestId);
        held.ifPresent(event -> {
            if (verification != null) {
                recordOutcome(event, verification == Verification.STEP_UP
                        ? PastDeniedDecisions.VERIFIED_BY_STEP_UP : PastDeniedDecisions.RELEASED_BY_ADMINISTRATOR);
            }
            event.addMetadata(VERIFIED_BY, verification != null ? verification.name() : null);
            event.addMetadata(VERIFICATION_WEIGHT, weight());
        });
        return held;
    }

    /**
     * An agent's request a CHALLENGE decided on it stopped, and its accountable person is asked to confirm that very
     * request: the facts kept for it are kept by the confirmation from now on. A confirmation of a request the challenge
     * in force stopped later says nothing about the decision, so nothing is kept for one.
     *
     * @param requestId the server's own id of the stopped request, never one the caller sent
     */
    public void awaitConfirmation(String userId, String requestId, String confirmationId) {
        if (dataStore == null || !StringUtils.hasText(userId) || !StringUtils.hasText(requestId)
                || !StringUtils.hasText(confirmationId)) {
            return;
        }
        try {
            String record = dataStore.takeVerificationLearning(userId.trim(), requestId);
            if (record != null) {
                dataStore.holdVerificationLearning(userId.trim(), CONFIRMATION_PREFIX + confirmationId, record);
            }
        } catch (Exception e) {
            log.error("Failed to keep a stopped request by its confirmation: userId={}", userId, e);
        }
    }

    /**
     * The accountable person confirmed the request and it is let through: the record of the decision that stopped it says
     * so. It is not learned: the person let one request through and did not vouch for the agent's usual behaviour.
     */
    public void confirmed(String userId, String confirmationId) {
        if (StringUtils.hasText(confirmationId)) {
            takeHeld(userId, CONFIRMATION_PREFIX + confirmationId).ifPresent(event ->
                    recordOutcome(event, PastDeniedDecisions.CONFIRMED_BY_ACCOUNTABLE_PERSON));
        }
    }

    /**
     * Writes how the decision that stopped the request ended on its record ({@link PastDeniedDecisions#OUTCOME_KEY}).
     * The record is the one of the request's own event, whatever kind it was stored as. The outcome is first kept by the
     * event, so a record stored after this still takes it when it is stored.
     */
    private void recordOutcome(SecurityEvent event, String outcome) {
        Object heldEventId = event.getMetadata() != null ? event.getMetadata().get(HeldRequestRecords.HELD_EVENT_ID) : null;
        if (heldEventId == null) {
            return;
        }
        if (dataStore != null) {
            try {
                dataStore.recordVerificationOutcome(heldEventId.toString(), outcome);
            } catch (RuntimeException e) {
                log.error("Failed to keep the outcome of a stopped request: userId={}", event.getUserId(), e);
            }
        }
        PastRecordQuery query = pastRecordQuery;
        if (query == null) {
            return;
        }
        try {
            for (String documentId : PastDeniedDecisions.documentIds(heldEventId.toString())) {
                query.recordOutcome(documentId, outcome);
            }
        } catch (RuntimeException e) {
            log.error("Failed to write the outcome of a stopped request on its record: userId={}", event.getUserId(), e);
        }
    }

    private Optional<SecurityEvent> takeHeld(String userId, String requestId) {
        if (!StringUtils.hasText(userId) || !StringUtils.hasText(requestId) || dataStore == null) {
            return Optional.empty();
        }
        try {
            String record = dataStore.takeVerificationLearning(userId.trim(), requestId);
            return record == null ? Optional.empty() : Optional.of(HeldRequestRecords.decode(record, false));
        } catch (Exception e) {
            log.error("Failed to take a request held for learning after verification: userId={}", userId, e);
            return Optional.empty();
        }
    }

    /**
     * Learns the user's request the step-up answered, from its kept facts, when it had run before the decision: the
     * baseline and the past records, and the work profile at the reduced weight. A request the decision stopped before
     * it ran is not learned here: its user may never send it again, or it may be stopped again. It joins the requests
     * the filter stopped under the challenge, which the step-up verifies, and is learned when it is sent again and let
     * through. Either way the step-up vouches for the identity values of the request. False when no facts are kept for
     * it.
     */
    public boolean learnStepUp(String userId, String requestId) {
        Optional<SecurityEvent> held = take(userId, requestId, Verification.STEP_UP);
        SecurityEvent event = held.orElse(null);
        boolean stopped = event != null && stoppedBeforeItRan(event);
        verifyStopped(userId, stopped ? event : null);
        if (event == null) {
            return false;
        }
        if (!stopped) {
            // The record of a request learned after the user passed the step-up says so.
            event.addMetadata(VectorDocumentMetadata.LEARNED_BY, LearnedBy.VERIFIED.name());
            if (securityLearningService != null) {
                securityLearningService.learnAndStore(userId.trim(), stepUpDecision(), event);
            }
            learnWorkProfile(event);
        }
        promoteVouched(userId.trim(), event);
        return true;
    }

    /**
     * Whether the request is known not to have run when it was decided. A synchronous method waits for its decision, and
     * so does an asynchronous one whose request the gate held.
     */
    private static boolean stoppedBeforeItRan(SecurityEvent event) {
        Map<String, Object> metadata = event.getMetadata() != null ? event.getMetadata() : Map.of();
        Object outcome = metadata.get("methodExecutionOutcome");
        return outcome != null ? ZeroTrustEventPublisher.METHOD_NOT_RUN.equals(outcome)
                : Boolean.TRUE.equals(TruthValues.parse(metadata.get("protectableSync")));
    }

    /**
     * The step-up the challenge asked for verifies the requests the filter stopped under it, and the challenged request
     * itself when it did not run.
     */
    private void verifyStopped(String userId, @Nullable SecurityEvent challenged) {
        if (!StringUtils.hasText(userId) || dataStore == null) {
            return;
        }
        try {
            String signature = requestSignature(challenged);
            if (signature != null) {
                dataStore.holdStoppedRequest(userId.trim(), signature);
            }
            dataStore.verifyStoppedRequests(userId.trim(), null);
        } catch (Exception e) {
            log.error("Failed to verify the requests a filter stopped after a step-up: userId={}", userId, e);
        }
    }

    /** The decision a passed step-up stands for when its request is learned. */
    private static SecurityDecision stepUpDecision() {
        return SecurityDecision.builder()
                .action(ZeroTrustAction.ALLOW)
                .confidence(0.95)
                .riskScore(0.05)
                .reasoning(STEP_UP_REASONING)
                .analysisTime(System.currentTimeMillis())
                .build();
    }

    /** The step-up vouches for the identity values of the request it answered. */
    private void promoteVouched(String userId, SecurityEvent event) {
        if (learningPromotionService == null || event.getMetadata() == null
                || !(event.getMetadata().get(HeldRequestRecords.IDENTITY_VALUES) instanceof Collection<?> values)
                || values.isEmpty()) {
            return;
        }
        try {
            // The held requests of the user within the tenant of the request the step-up answered.
            learningPromotionService.promoteVerified(LearningSubject.tenantOf(event), userId,
                    values.stream().map(String::valueOf).toList());
        } catch (RuntimeException e) {
            log.error("Failed to promote held requests after a step-up: userId={}", userId, e);
        }
    }

    /**
     * Keeps a request a web filter stopped under the user's CHALLENGE, by its method and URI. It is not the
     * challenged request: the decision was taken on another request, and this one reached no protected method, so it
     * has no facts to keep. The step-up the challenge asks for verifies it, and the first one sent again is learned
     * ({@link #learnResent}).
     */
    public void holdStopped(SecurityEvent event) {
        String signature = requestSignature(event);
        if (signature == null || dataStore == null) {
            return;
        }
        try {
            dataStore.holdStoppedRequest(event.getUserId().trim(), signature);
        } catch (Exception e) {
            log.error("Failed to keep a request a filter stopped for learning after verification: userId={}",
                    event.getUserId(), e);
        }
    }

    /**
     * Learns a request the decision in force allowed without analysis when it is the first one sent again, after the
     * user passed the step-up, of the requests stopped under the challenge. Sent again, it reached
     * the protected method with its own facts, so it is learned as the challenged request is: the baseline and the
     * past records from its facts, and the work profile at the reduced weight. Any other request is not learned here.
     * False when the request was not learned.
     */
    public boolean learnResent(SecurityEvent event) {
        if (!takeVerified(event)) {
            return false;
        }
        if (securityLearningService != null) {
            securityLearningService.learnVerifiedResend(event.getUserId().trim(), stepUpDecision(), event);
        }
        learnWorkProfile(event);
        return true;
    }

    /**
     * Whether an analysed request its decision allows is the first one sent again, after the user passed the step-up in
     * this session from this address and client, of the requests stopped under the challenge. The event then says that
     * its user was verified and the weight it is learned at, for the learning its decision brings: the request is
     * learned by that alone.
     */
    public boolean verifiedResend(SecurityEvent event) {
        return event != null && event.getMetadata() != null && event.getMetadata().get(VERIFIED_IN_CONTEXT) != null
                && takeVerified(event);
    }

    /**
     * Takes the request, once, from the stopped requests the step-up verified, and says so on its event. The request an
     * agent makes for the person is never the one the person sends again.
     */
    private boolean takeVerified(SecurityEvent event) {
        String signature = requestSignature(event);
        if (signature == null || dataStore == null) {
            return false;
        }
        LearningSubject subject = LearningSubject.of(event);
        if (subject != null && subject.agent()) {
            return false;
        }
        String userId = event.getUserId().trim();
        try {
            if (!dataStore.takeVerifiedStoppedRequest(userId, signature)) {
                return false;
            }
        } catch (Exception e) {
            log.error("Failed to take a stopped request a step-up verified: userId={}", userId, e);
            return false;
        }
        event.addMetadata(VERIFIED_BY, Verification.STEP_UP.name());
        event.addMetadata(VERIFICATION_WEIGHT, weight());
        return true;
    }

    /**
     * Learns a request the memory of SHADOW holds a CHALLENGE for, as {@link #learnStepUp} learns a request once
     * its user passed the step-up: the baseline, and the work profile at the reduced weight. No past record is stored
     * and no outcome is written on the decision's record, since no one was verified. False without a user.
     */
    public boolean learnShadowChallenge(SecurityEvent event) {
        if (event == null || !StringUtils.hasText(event.getUserId())) {
            return false;
        }
        if (securityLearningService != null) {
            securityLearningService.learnBaselineOnly(event.getUserId().trim(), stepUpDecision(), event);
        }
        learnWorkProfile(event);
        return true;
    }

    /** Adds the request to the user's work profile at the reduced weight. */
    public void learnWorkProfile(SecurityEvent event) {
        if (event == null || workProfileCollector == null) {
            return;
        }
        try {
            workProfileCollector.recordVerified(event, weight());
        } catch (Exception e) {
            log.error("Failed to learn a verified request in the work profile: userId={}", event.getUserId(), e);
        }
    }

    private double weight() {
        if (securityZeroTrustProperties == null || securityZeroTrustProperties.getBaseline() == null
                || securityZeroTrustProperties.getBaseline().getLearning() == null) {
            return DEFAULT_WEIGHT;
        }
        double weight = securityZeroTrustProperties.getBaseline().getLearning().getVerifiedWeight();
        return Double.isNaN(weight) ? DEFAULT_WEIGHT : Math.min(1.0, Math.max(0.0, weight));
    }

    private static String requestIdOf(SecurityEvent event) {
        Map<String, Object> metadata = event.getMetadata();
        if (metadata == null) {
            return null;
        }
        for (String key : new String[]{"requestId", "correlationId"}) {
            Object value = metadata.get(key);
            if (value != null && StringUtils.hasText(value.toString())) {
                return value.toString();
            }
        }
        return null;
    }

    /**
     * The method and URI a request is known by when it is sent again: the request the filter stopped and the
     * one sent again carry the same; null without them or without a user.
     */
    static String requestSignature(SecurityEvent event) {
        if (event == null || !StringUtils.hasText(event.getUserId()) || event.getMetadata() == null) {
            return null;
        }
        Map<String, Object> metadata = event.getMetadata();
        Object method = metadata.get("httpMethod");
        if (method == null || !StringUtils.hasText(method.toString())) {
            return null;
        }
        for (String key : new String[]{"requestUri", "httpUri", "requestPath"}) {
            Object value = metadata.get(key);
            if (value != null && StringUtils.hasText(value.toString())) {
                return method.toString().trim().toUpperCase(Locale.ROOT) + " " + value.toString().trim();
            }
        }
        return null;
    }
}
