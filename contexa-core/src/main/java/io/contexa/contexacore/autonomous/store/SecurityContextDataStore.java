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
package io.contexa.contexacore.autonomous.store;

import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public interface SecurityContextDataStore {

    /** How many observations a work profile or role scope keeps when the host does not say. */
    int DEFAULT_OBSERVATION_CAPACITY = 5_000;

    /**
     * Moves on each time what accounts may do changes, across the nodes that share this store. A session behind
     * it reads its account again. A store of the application's own that keeps no version leaves sessions as they are.
     */
    default long authoritiesVersion() {
        return 0L;
    }

    /** Tells open sessions that accounts changed. */
    default void advanceAuthoritiesVersion() {
    }

    /**
     * How many work profile or role scope observations each scope keeps, the oldest leaving first; the
     * collectors read the usual behaviour from up to this many.
     */
    default int observationCapacity() {
        return DEFAULT_OBSERVATION_CAPACITY;
    }

    enum EventProcessingClaim {
        ACQUIRED,
        IN_FLIGHT,
        PROCESSED
    }

    record EventProcessingLease(EventProcessingClaim claim, String ownerToken) {
        public EventProcessingLease {
            if (claim == null) {
                throw new IllegalArgumentException("claim is required");
            }
            if (claim == EventProcessingClaim.ACQUIRED
                    && (ownerToken == null || ownerToken.isBlank())) {
                throw new IllegalArgumentException("ownerToken is required for an acquired claim");
            }
        }
    }

    void addSessionAction(String sessionId, String action);

    List<String> getRecentSessionActions(String sessionId, int count);

    /** Adds one decision of the session (an encoded {@link SessionDecisionRecord}), oldest first. */
    default void addSessionDecision(String sessionId, String decisionRecord) {
    }

    /**
     * Takes back the latest such decision of the session: the application refused a request that was recorded as allowed
     * before its method ran. A store that takes none back keeps it beside the refusal recorded after it.
     */
    default void removeSessionDecision(String sessionId, String decisionRecord) {
    }

    /** The session's most recent decisions, oldest first; null when the store keeps no decision history. */
    default List<String> getRecentSessionDecisions(String sessionId, int count) {
        return null;
    }

    /**
     * Carries a session's records to its new id when the servlet container replaces the id of the same session, as
     * session fixation protection does at sign-in and at a step-up MFA. The old id's records go before anything the
     * new id already holds; the old id keeps none.
     */
    default void moveSessionRecords(String fromSessionId, String toSessionId) {
    }

    /**
     * The ids the session had before its id was replaced, newest first. Records written under an
     * old id (past records, work profile observations) still belong to the session; empty when the store keeps none.
     */
    default List<String> getSessionPreviousIds(String sessionId) {
        return List.of();
    }

    /**
     * Records, once, the client a session first came from as the session narrative collector encodes it (operating
     * system, browser, network, address and user agent fingerprint). A later call for the same session changes nothing.
     */
    default void setSessionFirstClientIfAbsent(String sessionId, String firstClient) {
    }

    /** The client the session first came from; null when the store keeps none. */
    default String getSessionFirstClient(String sessionId) {
        return null;
    }

    /**
     * Persists one session narrative step (session start, action family, protectable path, request interval,
     * last request timestamp/path, and first client). Redis-backed implementations batch the independent list and
     * key writes in a single pipeline round-trip while preserving exact data parity with the individual methods.
     */
    default void recordSessionNarrativeStep(
            String sessionId,
            long requestTimestamp,
            String actionFamily,
            String protectablePath,
            Long intervalMs,
            String currentPath,
            String firstClientEncoded) {
        setSessionStartedAtIfAbsent(sessionId, requestTimestamp);
        if (actionFamily != null && !actionFamily.isBlank()) {
            addSessionNarrativeActionFamily(sessionId, actionFamily, requestTimestamp);
        }
        if (protectablePath != null) {
            addSessionProtectableAccess(sessionId, protectablePath, requestTimestamp);
        }
        if (intervalMs != null) {
            addSessionRequestInterval(sessionId, intervalMs, requestTimestamp);
        }
        recordSessionLastRequest(sessionId, requestTimestamp, currentPath);
        if (firstClientEncoded != null) {
            setSessionFirstClientIfAbsent(sessionId, firstClientEncoded);
        }
    }

    /**
     * Persists an unanalysed request's session narrative step, session decision record, and user-session index entry.
     * Redis-backed stores collapse the interval lookup and all independent writes into a single atomic Lua round-trip
     * while preserving exact data parity with the individual methods.
     */
    default void recordUnanalysedSessionStep(
            String sessionId,
            long requestTimestamp,
            boolean promptRelevantPath,
            String actionFamily,
            String protectablePath,
            String currentPath,
            String firstClientEncoded,
            String decisionRecord,
            String trackedUserId) {
        if (sessionId == null || sessionId.isBlank()) {
            return;
        }
        if (!promptRelevantPath) {
            setSessionStartedAtIfAbsent(sessionId, requestTimestamp);
        } else {
            Long previousTimestamp = peekSessionLastRequestTime(sessionId);
            Long intervalMs = (previousTimestamp != null && requestTimestamp >= previousTimestamp)
                    ? requestTimestamp - previousTimestamp : null;
            recordSessionNarrativeStep(
                    sessionId,
                    requestTimestamp,
                    actionFamily,
                    protectablePath,
                    intervalMs,
                    currentPath,
                    firstClientEncoded);
        }
        if (decisionRecord != null) {
            addSessionDecision(sessionId, decisionRecord);
        }
        if (trackedUserId != null && !trackedUserId.isBlank()) {
            trackUserSession(trackedUserId, sessionId);
        }
    }

    /**
     * Keeps the facts of a request a restriction stopped (CHALLENGE, ESCALATE or BLOCK), so that they are learned at
     * a reduced weight once the user is verified or an administrator releases the block. A store that keeps
     * none learns nothing from them.
     */
    default void holdVerificationLearning(String userId, String requestId, String record) {
    }

    /** Takes, once, the facts kept for the user's request; null when none are kept. */
    default String takeVerificationLearning(String userId, String requestId) {
        return null;
    }

    /**
     * Keeps, by its method and URI, a request a web filter stopped under the user's CHALLENGE, while the challenge is
     * in force. The stopped request reached no protected method, so it has no facts to keep; the step-up the
     * challenge asks for verifies it, and the first one sent again is learned. The first requests a challenge stops
     * are kept, each once; a stop after a verification keeps them anew. A store that keeps none learns no request
     * sent again after a step-up.
     */
    default void holdStoppedRequest(String userId, String requestSignature) {
    }

    /**
     * Marks the user's stopped requests verified by the passed step-up, while the ALLOW the step-up writes is in
     * force. The given request, a challenged request the step-up learns from its kept facts, is left out; requests
     * already verified stay as they are.
     */
    default void verifyStoppedRequests(String userId, String learnedRequestSignature) {
    }

    /**
     * Whether the request is one of the user's stopped requests the step-up verified. True once: after it no
     * request of the user is taken until the next verification.
     */
    default boolean takeVerifiedStoppedRequest(String userId, String requestSignature) {
        return false;
    }

    /**
     * Keeps, by the event of a request a restriction stopped, how its verification ended, so that the record of the
     * decision stored after the verification ended still takes the outcome. A store that keeps none leaves
     * such a record without it.
     */
    default void recordVerificationOutcome(String eventId, String outcome) {
    }

    /** How the verification of the event's stopped request ended; null when none is kept. */
    default String verificationOutcome(String eventId) {
        return null;
    }

    /**
     * Remembers, for {@code retention}, that the user's account was deleted at {@code deletedAt} on the server clock,
     * so that the late writes of the requests the account made before are told apart from those of a later account of
     * the same name. {@link #deleteUserData} keeps it. A store that keeps none tells no late write apart.
     */
    default void recordAccountDeletion(String userId, Instant deletedAt, Duration retention) {
    }

    /** When the user's account was last deleted, while the deletion is remembered; null otherwise. */
    default Instant accountDeletedAt(String userId) {
        return null;
    }

    /**
     * Keeps an allowed request whose first-seen values wait for promotion before they are learned. A store
     * that keeps none cannot promote them.
     */
    default void holdPromotionLearning(String userId, String requestId, String record) {
    }

    /** The user's held requests by request id; empty when none are kept. */
    default Map<String, String> promotionLearning(String userId) {
        return Map.of();
    }

    /** Removes the user's held requests of these ids, once they are learned. */
    default void removePromotionLearning(String userId, Collection<String> requestIds) {
    }

    void addSessionNarrativeActionFamily(String sessionId, String actionFamily);

    /**
     * Adds the action family of a request made at {@code requestTimestamp}. A session's requests can be decided, and
     * so recorded, out of the order they were made; the session's sequences are read in the order the requests were
     * made. A store that keeps no request time adds the family in the order of the calls.
     */
    default void addSessionNarrativeActionFamily(String sessionId, String actionFamily, long requestTimestamp) {
        addSessionNarrativeActionFamily(sessionId, actionFamily);
    }

    List<String> getRecentSessionNarrativeActionFamilies(String sessionId, int count);

    void addSessionProtectableAccess(String sessionId, String resourcePath);

    /** Adds the protected resource a request made at {@code requestTimestamp} accessed, as the families are added. */
    default void addSessionProtectableAccess(String sessionId, String resourcePath, long requestTimestamp) {
        addSessionProtectableAccess(sessionId, resourcePath);
    }

    List<String> getRecentSessionProtectableAccesses(String sessionId, int count);

    void addSessionRequestInterval(String sessionId, long intervalMs);

    /** Adds the interval before a request made at {@code requestTimestamp}, as the families are added. */
    default void addSessionRequestInterval(String sessionId, long intervalMs, long requestTimestamp) {
        addSessionRequestInterval(sessionId, intervalMs);
    }

    List<Long> getRecentSessionRequestIntervals(String sessionId, int count);

    void setSessionStartedAt(String sessionId, long timestamp);

    /**
     * Records when a session started only when no start time is held yet, keeping the existing TTL fresh when one is.
     */
    default void setSessionStartedAtIfAbsent(String sessionId, long timestamp) {
        if (getSessionStartedAt(sessionId) == null) {
            setSessionStartedAt(sessionId, timestamp);
        }
    }

    Long getSessionStartedAt(String sessionId);

    void setSessionLastRequestTime(String sessionId, long timestamp);

    Long getSessionLastRequestTime(String sessionId);

    /** Reads the session's last request timestamp without an extra TTL touch when a write immediately follows. */
    default Long peekSessionLastRequestTime(String sessionId) {
        return getSessionLastRequestTime(sessionId);
    }

    void setSessionPreviousPath(String sessionId, String path);

    String getSessionPreviousPath(String sessionId);

    /**
     * Records a request of the session as its last one, its time and, when given, its path, unless a later request of
     * the session is already recorded: requests decided out of the order they were made leave the latest one made.
     * A store that cannot compare and set at once does it in two steps.
     */
    default void recordSessionLastRequest(String sessionId, long timestamp, String path) {
        Long recorded = getSessionLastRequestTime(sessionId);
        if (recorded != null && recorded > timestamp) {
            return;
        }
        setSessionLastRequestTime(sessionId, timestamp);
        if (path != null) {
            setSessionPreviousPath(sessionId, path);
        }
    }

    void setSessionRisk(String sessionId, double riskScore);

    void addWorkProfileObservation(String tenantId, String userId, String observation);

    /**
     * Takes back the latest such observation of the user, as {@link #removeSessionDecision} takes back the decision of
     * a request the application refused. A store that takes none back keeps it as usual behaviour.
     */
    default void removeWorkProfileObservation(String tenantId, String userId, String observation) {
    }

    List<String> getRecentWorkProfileObservations(String tenantId, String userId, int count);

    void addRoleScopeObservation(String tenantId, String scopeKey, String observation);

    /**
     * Takes back the latest such observation of the scope, as {@link #removeSessionDecision} takes back the decision of
     * a request the application refused. A store that takes none back keeps it beside the denied one.
     */
    default void removeRoleScopeObservation(String tenantId, String scopeKey, String observation) {
    }

    List<String> getRecentRoleScopeObservations(String tenantId, String scopeKey, int count);

    void addPermissionChangeObservation(String tenantId, String userId, String observation);

    List<String> getRecentPermissionChangeObservations(String tenantId, String userId, int count);

    void setAuthorizationScopeState(String tenantId, String userId, String state);

    String getAuthorizationScopeState(String tenantId, String userId);

    /** Reads stored scope without extending its lifetime. Custom stores must opt in. */
    default String peekAuthorizationScopeState(String tenantId, String userId) {
        throw new UnsupportedOperationException("Non-touching authorization scope read is not supported");
    }

    void setLastRequestTime(String userId, long timestamp);

    Long getLastRequestTime(String userId);

    void setPreviousPath(String userId, String path);

    String getPreviousPath(String userId);

    void recordLoginFailure(String userId, String clientIp, long currentTimeMs);

    int getRecentLoginFailureCount(String userId, String clientIp, long windowStartMs, long currentTimeMs);

    /**
     * The user's own failed sign-ins in the window: failures of other users from the same address are not counted.
     * Null when the user is unknown or the store cannot tell, as for a name without a record while the store has just let
     * go of others to keep within {@link LoginFailureRecording#MAX_KEYS}.
     */
    default Integer findRecentLoginFailures(String userId, long windowStartMs, long currentTimeMs) {
        if (userId == null || userId.isBlank()) {
            return null;
        }
        return getRecentLoginFailureCount(userId, null, windowStartMs, currentTimeMs);
    }

    boolean isMfaVerified(String userId);

    void markMfaVerified(String userId);

    /**
     * Marks the user's MFA with the time it was completed on the request clock (null: now). The mark itself lasts its
     * own time on the server clock.
     */
    default void markMfaVerified(String userId, Instant verifiedAt) {
        markMfaVerified(userId);
    }

    /**
     * When the user last completed MFA in any session, while the mark lasts; null when unknown. It is a fact of the
     * user, not of the session a request belongs to.
     */
    default Instant getLastMfaVerifiedAt(String userId) {
        return null;
    }

    /**
     * Keeps that the user passed the step-up of a CHALLENGE in this context (the session, its address and its
     * client), at the given time on the request clock, for as long as the session's decisions are kept: they hold the
     * challenge it answered, and a challenge told without its answer reads as one never passed. Unlike the user's MFA
     * mark it is a fact of the context: only a request of the same context is told it passed. It is told to the judge
     * with its time and lets no request on by itself.
     */
    default void markChallengeVerified(String userId, String contextBindingHash, Instant verifiedAt) {
    }

    /** When the user passed a step-up in this context, while that lasts; null when unknown. */
    default Instant getChallengeVerifiedAt(String userId, String contextBindingHash) {
        return null;
    }

    /**
     * Snapshot of stored authentication context fields read together for a request entering Zero Trust analysis.
     */
    record StoredSecurityContextRead(
            Instant stepUpPassedAt,
            boolean lastMfaChecked,
            Instant lastMfaElsewhere,
            boolean failuresChecked,
            Integer failures) {
    }

    /**
     * Reads stored authentication context (context-bound step-up MFA, user-level MFA elsewhere, and recent login
     * failures) together. Redis-backed implementations execute these lookups in a single pipeline round-trip.
     */
    default StoredSecurityContextRead readStoredSecurityContext(
            String userId,
            String contextBindingHash,
            boolean readLastMfaIfNoStepUp,
            boolean readFailures,
            long failureWindowStartMs,
            long failureWindowEndMs) {
        Instant stepUpPassedAt = getChallengeVerifiedAt(userId, contextBindingHash);
        boolean lastMfaChecked = false;
        Instant lastMfaElsewhere = null;
        if (readLastMfaIfNoStepUp && stepUpPassedAt == null) {
            lastMfaElsewhere = getLastMfaVerifiedAt(userId);
            lastMfaChecked = true;
        }
        boolean failuresChecked = false;
        Integer failures = null;
        if (readFailures) {
            failures = findRecentLoginFailures(userId, failureWindowStartMs, failureWindowEndMs);
            failuresChecked = true;
        }
        return new StoredSecurityContextRead(
                stepUpPassedAt, lastMfaChecked, lastMfaElsewhere, failuresChecked, failures);
    }

    /**
     * Removes every per-user record of a user whose account is deleted, in all tenants: work-profile, permission
     * change and authorization scope observations, request tracking, MFA verification, login failures by user and
     * the tracked sessions. Shared records (role scopes, sessions, events) are kept. Stores that cannot delete must
     * fail loudly rather than keep the records silently.
     */
    default void deleteUserData(String userId) {
        throw new UnsupportedOperationException(
                "User context deletion is not supported by " + getClass().getSimpleName());
    }

    /**
     * Whether an operator quarantined the learning of a scope ({@code agent:<id>} or
     * {@code delegation:<id>}): its requests learn nothing and the agent's learning is not read. Stores that cannot keep
     * it must fail loudly rather than drop an operator's quarantine.
     */
    default void setLearningQuarantined(String scope, boolean quarantined) {
        throw new UnsupportedOperationException(
                "Learning quarantine is not supported by " + getClass().getSimpleName());
    }

    /** Whether the scope's learning is quarantined; a store that keeps none says no. */
    default boolean learningQuarantined(String scope) {
        return false;
    }

    /** The scopes whose learning is quarantined; a store that keeps none has none. */
    default Set<String> learningQuarantineScopes() {
        return Set.of();
    }

    /**
     * A quarantine has no expiry, so one an operator made before the application was given a name must not end with the
     * keys it had before: the scopes quarantined under the earlier key are added to those of the application, once. The
     * earlier key is left as it is, and a scope the operator releases afterwards stays released. A quarantine only keeps
     * learning from being read or written, so a scope added from the earlier key can make a decision more careful and
     * never less.
     *
     * @return the number of scopes added; 0 when nothing earlier is there, when it was done before, and for a store that
     *         has no earlier key
     */
    default int carryOverLearningQuarantine() {
        return 0;
    }

    /**
     * Removes the work-profile observations of every learning key of the agent, in all tenants
     * ({@code <user>::agent::<id>}); the number of keys removed. Stores that cannot delete must fail loudly.
     */
    default int deleteAgentLearning(String agentId) {
        throw new UnsupportedOperationException(
                "Agent learning deletion is not supported by " + getClass().getSimpleName());
    }

    EventProcessingClaim claimEventProcessing(String eventId);

    default EventProcessingLease claimEventProcessingLease(String eventId) {
        EventProcessingClaim claim = claimEventProcessing(eventId);
        return new EventProcessingLease(
                claim,
                claim == EventProcessingClaim.ACQUIRED ? UUID.randomUUID().toString() : null);
    }

    default boolean isEventProcessingOwner(String eventId, String ownerToken) {
        return ownerToken != null && !ownerToken.isBlank();
    }

    void markEventProcessed(String eventId);

    default boolean markEventProcessed(String eventId, String ownerToken) {
        if (!isEventProcessingOwner(eventId, ownerToken)) {
            return false;
        }
        markEventProcessed(eventId);
        return true;
    }

    void releaseEventProcessing(String eventId);

    default boolean releaseEventProcessing(String eventId, String ownerToken) {
        if (!isEventProcessingOwner(eventId, ownerToken)) {
            return false;
        }
        releaseEventProcessing(eventId);
        return true;
    }

    default boolean tryMarkEventAsProcessed(String eventId) {
        EventProcessingClaim claim = claimEventProcessing(eventId);
        if (claim != EventProcessingClaim.ACQUIRED) {
            return false;
        }
        markEventProcessed(eventId);
        return true;
    }

    void storeSoarExecution(String eventId, Object data);

    void trackUserSession(String userId, String sessionId);

    /** The sessions the user holds, as tracked; null when the store keeps no session list. */
    default Set<String> getUserSessions(String userId) {
        return null;
    }
}
