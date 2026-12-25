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

import java.time.Instant;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

abstract class AbstractSecurityContextDataStoreContractTest {

    protected SecurityContextDataStore store;

    protected abstract SecurityContextDataStore createStore();

    protected abstract SecurityContextDataStore createStoreWithEventProcessedTtl(Duration ttl);

    protected abstract SecurityContextDataStore createStoreWithLoginFailureRetention(Duration retention);

    protected abstract SecurityContextDataStore createStoreWithAllowValidity(Duration validity);

    /** A store whose stopped requests wait for the given CHALLENGE validity. */
    protected abstract SecurityContextDataStore createStoreWithChallengeValidity(Duration validity);

    /** A store keeping the given number of observations in each scope. */
    protected abstract SecurityContextDataStore createStoreWithObservationCapacity(int capacity);

    /**
     * Lets {@code elapsed} pass for the records of {@link #store}, as the store's clock sees it: every key's
     * expiry comes that much nearer, and a key whose expiry passes is gone.
     */
    protected abstract void passTime(Duration elapsed);

    /** Whether {@link #store} still holds a risk score for the session (no read of it is offered). */
    protected abstract boolean holdsSessionRisk(String sessionId);

    /** The process of {@link #store} is gone and another took its place: what the store of the new process sees. */
    protected abstract SecurityContextDataStore storeOfTheNextProcess();

    /** How many keys of failed sign-ins {@link #store} holds, the order they are kept in included. */
    protected abstract long heldLoginFailureKeys();

    @Test
    @DisplayName("The version of accounts moves on with each change")
    void q14_theVersionOfAccountsMovesOnWithEachChange() {
        SecurityContextDataStore store = createStore();
        long before = store.authoritiesVersion();

        store.advanceAuthoritiesVersion();

        assertThat(store.authoritiesVersion()).isGreaterThan(before);
    }

    @BeforeEach
    void setUpStore() {
        store = createStore();
    }

    @Test
    @DisplayName("claimEventProcessing returns ACQUIRED for a fresh event")
    void claim_freshEvent_acquired() {
        assertThat(store.claimEventProcessing("event-fresh"))
                .isEqualTo(SecurityContextDataStore.EventProcessingClaim.ACQUIRED);
    }

    @Test
    @DisplayName("claimEventProcessing returns IN_FLIGHT when already claimed but not yet marked processed")
    void claim_inFlight_afterAcquire() {
        store.claimEventProcessing("event-inflight");

        assertThat(store.claimEventProcessing("event-inflight"))
                .isEqualTo(SecurityContextDataStore.EventProcessingClaim.IN_FLIGHT);
    }

    @Test
    @DisplayName("claimEventProcessing returns PROCESSED after markEventProcessed")
    void claim_processed_afterMark() {
        store.claimEventProcessing("event-done");
        store.markEventProcessed("event-done");

        assertThat(store.claimEventProcessing("event-done"))
                .isEqualTo(SecurityContextDataStore.EventProcessingClaim.PROCESSED);
    }

    @Test
    @DisplayName("Processed event re-opens for claim after event-processed TTL expires")
    void markEventProcessed_expiresAfterTtl() {
        SecurityContextDataStore ttlStore = createStoreWithEventProcessedTtl(Duration.ofMillis(300));
        ttlStore.claimEventProcessing("event-ttl");
        ttlStore.markEventProcessed("event-ttl");

        assertThat(ttlStore.claimEventProcessing("event-ttl"))
                .isEqualTo(SecurityContextDataStore.EventProcessingClaim.PROCESSED);

        Awaitility.await()
                .atMost(Duration.ofSeconds(5))
                .pollInterval(Duration.ofMillis(100))
                .untilAsserted(() -> assertThat(ttlStore.claimEventProcessing("event-ttl"))
                        .as("processed event must become claimable again after TTL")
                        .isEqualTo(SecurityContextDataStore.EventProcessingClaim.ACQUIRED));
    }

    @Test
    @DisplayName("a claim does not outlive the process that made it")
    void claimEventProcessing_aClaimOfADeadProcessLeavesTheEventToTheNextOne() {
        store.claimEventProcessing("event-of-the-dead");

        assertThat(storeOfTheNextProcess().claimEventProcessing("event-of-the-dead"))
                .isEqualTo(SecurityContextDataStore.EventProcessingClaim.ACQUIRED);
    }

    @Test
    @DisplayName("releaseEventProcessing frees an in-flight claim")
    void release_freesInFlight() {
        store.claimEventProcessing("event-rel");
        store.releaseEventProcessing("event-rel");

        assertThat(store.claimEventProcessing("event-rel"))
                .isEqualTo(SecurityContextDataStore.EventProcessingClaim.ACQUIRED);
    }

    @Test
    @DisplayName("login failure context is counted by user and client IP without double-counting")
    void loginFailureContext_isAvailableForPromptProjection() {
        long now = System.currentTimeMillis();
        store.recordLoginFailure("alice", "203.0.113.10", now - 2_000);
        store.recordLoginFailure("alice", null, now - 1_000);

        assertThat(store.getRecentLoginFailureCount(
                "alice", "203.0.113.10", now - 5_000, now)).isEqualTo(2);
    }

    @Test
    @DisplayName("a user's failures are counted by the user, not by an address shared with other users")
    void loginFailures_areCountedByUser() {
        long now = System.currentTimeMillis();
        store.recordLoginFailure("alice", "203.0.113.10", now - 3_000);
        store.recordLoginFailure("bob", "203.0.113.10", now - 2_000);
        store.recordLoginFailure("bob", "203.0.113.10", now - 1_000);

        assertThat(store.findRecentLoginFailures("alice", now - 60_000, now)).isEqualTo(1);
        assertThat(store.findRecentLoginFailures(null, now - 60_000, now)).isNull();
    }

    @Test
    @DisplayName("failures stay countable for the configured window, not only five minutes")
    void loginFailures_stayForTheConfiguredWindow() {
        SecurityContextDataStore longWindow = createStoreWithLoginFailureRetention(Duration.ofMinutes(15));
        long first = System.currentTimeMillis() - Duration.ofMinutes(7).toMillis();
        longWindow.recordLoginFailure("erin", null, first);
        longWindow.recordLoginFailure("erin", null, first + 1_000);
        long later = first + Duration.ofMinutes(6).toMillis() + 15_000;
        longWindow.recordLoginFailure("erin", null, later);

        assertThat(longWindow.findRecentLoginFailures("erin", later - Duration.ofMinutes(15).toMillis(), later))
                .isEqualTo(3);
    }

    @Test
    @DisplayName("MFA completion context is available after verification")
    void mfaCompletionContext_isAvailableForPromptProjection() {
        assertThat(store.isMfaVerified("alice")).isFalse();
        assertThat(store.getLastMfaVerifiedAt("alice")).isNull();
        Instant before = Instant.now().minusSeconds(1);
        store.markMfaVerified("alice");
        assertThat(store.isMfaVerified("alice")).isTrue();
        // The mark keeps when the MFA happened, so a request can say how long ago the user completed it.
        assertThat(store.getLastMfaVerifiedAt("alice")).isAfterOrEqualTo(before);
    }

    @Test
    @DisplayName("MFA completion keeps the time of the request that completed it")
    void mfaCompletion_keepsTheRequestTime() {
        Instant requestTime = Instant.parse("2026-09-30T03:15:00Z");

        store.markMfaVerified("carol", requestTime);

        assertThat(store.isMfaVerified("carol")).isTrue();
        assertThat(store.getLastMfaVerifiedAt("carol")).isEqualTo(requestTime);
    }

    @Test
    @DisplayName("a session's decisions are kept oldest first, repeats included, and the most recent are read")
    void sessionDecisions_keepTheirOrder() {
        for (int number = 1; number <= 4; number++) {
            store.addSessionDecision("session-decisions", "decision-" + number);
        }
        store.addSessionDecision("session-decisions", "decision-4");

        assertThat(store.getRecentSessionDecisions("session-decisions", 3))
                .containsExactly("decision-3", "decision-4", "decision-4");
        assertThat(store.getRecentSessionDecisions("session-other", 3)).isEmpty();
    }

    @Test
    @DisplayName("the record of a request the application refused is taken back once, the latest of its like")
    void aRecordOfARefusedRequestIsTakenBackOnce() {
        for (String decision : List.of("allowed", "challenged", "allowed", "later")) {
            store.addSessionDecision("session-refused", decision);
        }
        store.addRoleScopeObservation("tenant-refused", "scope", "observation-1");
        store.addRoleScopeObservation("tenant-refused", "scope", "observation-2");

        store.removeSessionDecision("session-refused", "allowed");
        store.removeSessionDecision("session-refused", "never recorded");
        store.removeSessionDecision("session-unknown", "allowed");
        store.removeRoleScopeObservation("tenant-refused", "scope", "observation-1");
        store.removeRoleScopeObservation("tenant-other", "scope", "observation-2");

        assertThat(store.getRecentSessionDecisions("session-refused", 10)).containsExactly("allowed", "challenged", "later");
        assertThat(store.getRecentRoleScopeObservations("tenant-refused", "scope", 10)).containsExactly("observation-2");

        store.removeRoleScopeObservation("tenant-refused", "scope", "observation-2");
        assertThat(store.getRecentRoleScopeObservations("tenant-refused", "scope", 10)).isEmpty();
        store.addRoleScopeObservation("tenant-refused", "scope", "observation-3");
        assertThat(store.getRecentRoleScopeObservations("tenant-refused", "scope", 10)).containsExactly("observation-3");

        store.addWorkProfileObservation("tenant-refused", "alice", "work-1");
        store.addWorkProfileObservation("tenant-refused", "alice", "work-2");
        store.removeWorkProfileObservation("tenant-refused", "alice", "work-2");
        store.removeWorkProfileObservation("tenant-refused", "bob", "work-1");
        assertThat(store.getRecentWorkProfileObservations("tenant-refused", "alice", 10)).containsExactly("work-1");
    }

    @Test
    @DisplayName("a session's narrative is read in the order its requests were made, though decided out of it")
    void sessionNarrative_isReadInTheOrderTheRequestsWereMade() {
        store.addSessionNarrativeActionFamily("session-order", "READ", 1_000L);
        store.addSessionProtectableAccess("session-order", "/api/a", 1_000L);
        // The request made at 2_005 was decided before the one made at 2_000.
        store.addSessionNarrativeActionFamily("session-order", "DELETE", 2_005L);
        store.addSessionProtectableAccess("session-order", "/api/c", 2_005L);
        store.addSessionRequestInterval("session-order", 1_005L, 2_005L);
        store.addSessionNarrativeActionFamily("session-order", "EXPORT", 2_000L);
        store.addSessionProtectableAccess("session-order", "/api/b", 2_000L);
        store.addSessionRequestInterval("session-order", 1_000L, 2_000L);

        assertThat(store.getRecentSessionNarrativeActionFamilies("session-order", 10))
                .containsExactly("READ", "EXPORT", "DELETE");
        assertThat(store.getRecentSessionProtectableAccesses("session-order", 10))
                .containsExactly("/api/a", "/api/b", "/api/c");
        assertThat(store.getRecentSessionProtectableAccesses("session-order", 2)).containsExactly("/api/b", "/api/c");
        assertThat(store.getRecentSessionRequestIntervals("session-order", 10)).containsExactly(1_000L, 1_005L);
    }

    @Test
    @DisplayName("an entry kept without its request time keeps its place after the entry before it")
    void sessionNarrative_entriesWithoutTheirRequestTimeKeepTheirPlace() {
        store.addSessionProtectableAccess("session-mixed", "/api/kept-before");
        store.addSessionProtectableAccess("session-mixed", "/api/late", 3_000L);
        store.addSessionProtectableAccess("session-mixed", "/api/early", 2_000L);
        store.addSessionProtectableAccess("session-mixed", "/api/kept-after");

        assertThat(store.getRecentSessionProtectableAccesses("session-mixed", 10))
                .containsExactly("/api/kept-before", "/api/early", "/api/kept-after", "/api/late");
    }

    @Test
    @DisplayName("a session's last request is the latest one made, whichever was decided last")
    void sessionLastRequest_isTheLatestRequestMade() {
        store.recordSessionLastRequest("session-last", 2_005L, "/api/c");
        store.recordSessionLastRequest("session-last", 2_000L, "/api/b");

        assertThat(store.getSessionLastRequestTime("session-last")).isEqualTo(2_005L);
        assertThat(store.getSessionPreviousPath("session-last")).isEqualTo("/api/c");

        store.recordSessionLastRequest("session-last", 3_000L, null);
        assertThat(store.getSessionLastRequestTime("session-last")).isEqualTo(3_000L);
        assertThat(store.getSessionPreviousPath("session-last")).isEqualTo("/api/c");

        store.recordSessionLastRequest("session-last", 4_000L, "/api/d");
        assertThat(store.getSessionLastRequestTime("session-last")).isEqualTo(4_000L);
        assertThat(store.getSessionPreviousPath("session-last")).isEqualTo("/api/d");
    }

    @Test
    @DisplayName("how the verification of a stopped request ended is kept by its event, for a record stored after it")
    void verificationOutcome_isKeptByTheEvent() {
        store.recordVerificationOutcome("event-held", "verified by step-up");

        assertThat(store.verificationOutcome("event-held")).isEqualTo("verified by step-up");
        assertThat(store.verificationOutcome("event-other")).isNull();
    }

    @Test
    @DisplayName("the facts of a request a restriction stopped are kept until they are taken, once")
    void verificationLearning_isTakenOnce() {
        store.holdVerificationLearning("user-held", "request-1", "{\"requestPath\":\"/api/a\"}");
        store.holdVerificationLearning("user-held", "request-2", "{\"requestPath\":\"/api/b\"}");

        assertThat(store.takeVerificationLearning("user-held", "request-1")).isEqualTo("{\"requestPath\":\"/api/a\"}");
        assertThat(store.takeVerificationLearning("user-held", "request-1")).isNull();
        assertThat(store.takeVerificationLearning("user-other", "request-2")).isNull();
        assertThat(store.takeVerificationLearning("user-held", "request-2")).isEqualTo("{\"requestPath\":\"/api/b\"}");
        // The kept facts are the user's data and go with it.
        store.holdVerificationLearning("user-held", "request-3", "{}");
        store.deleteUserData("user-held");
        assertThat(store.takeVerificationLearning("user-held", "request-3")).isNull();
    }

    @Test
    @DisplayName("a verified stopped request lasts as long as the ALLOW the step-up writes, the one left out too")
    void stoppedRequests_lastAsLongAsTheAllow() {
        SecurityContextDataStore store = createStoreWithAllowValidity(Duration.ofSeconds(40));
        store.holdStoppedRequest("user-window", "POST /api/a");
        store.holdStoppedRequest("user-window", "POST /api/b");
        store.holdStoppedRequest("user-window-late", "POST /api/a");

        store.verifyStoppedRequests("user-window", "POST /api/a");
        store.verifyStoppedRequests("user-window-late", null);
        passTime(Duration.ofSeconds(35));

        assertThat(store.takeVerifiedStoppedRequest("user-window", "POST /api/a")).as("left out").isFalse();
        assertThat(store.takeVerifiedStoppedRequest("user-window", "POST /api/b")).as("within the time").isTrue();

        passTime(Duration.ofSeconds(6));

        assertThat(store.takeVerifiedStoppedRequest("user-window-late", "POST /api/a")).as("past the time").isFalse();
    }

    private void assertAStoppedRequestWaits(SecurityContextDataStore store, String user, Duration time) {
        store.holdStoppedRequest(user + "-in-time", "POST /api/a");
        store.holdStoppedRequest(user + "-late", "POST /api/a");
        passTime(time.minusSeconds(5));

        store.verifyStoppedRequests(user + "-in-time", null);
        assertThat(store.takeVerifiedStoppedRequest(user + "-in-time", "POST /api/a")).as("within the time").isTrue();

        passTime(Duration.ofSeconds(6));

        store.verifyStoppedRequests(user + "-late", null);
        assertThat(store.takeVerifiedStoppedRequest(user + "-late", "POST /api/a")).as("past the time").isFalse();
    }

    @Test
    @DisplayName("without a setting a stopped request waits for verification for the production CHALLENGE time (1800 s)")
    void stoppedRequests_waitTheProductionChallengeWithoutASetting() {
        assertAStoppedRequestWaits(store, "user-challenge-default", Duration.ofSeconds(1800));
    }

    @Test
    @DisplayName("with a CHALLENGE time set a stopped request waits for verification for that time only")
    void stoppedRequests_waitTheChallengeSet() {
        assertAStoppedRequestWaits(createStoreWithChallengeValidity(Duration.ofSeconds(40)), "user-challenge-set",
                Duration.ofSeconds(40));
    }

    @Test
    @DisplayName("a zero, negative or empty CHALLENGE setting reads as the default (1800 s)")
    void stoppedRequests_aChallengeValidityThatIsNotPositiveReadsAsTheDefault() {
        String[] names = {"zero", "negative", "empty"};
        Duration[] invalid = {Duration.ZERO, Duration.ofSeconds(-1), null};
        for (int i = 0; i < invalid.length; i++) {
            assertAStoppedRequestWaits(createStoreWithChallengeValidity(invalid[i]), "user-challenge-" + names[i],
                    Duration.ofSeconds(1800));
        }
    }

    @Test
    @DisplayName("a request a filter stopped under a challenge is taken once, after the step-up verified it")
    void stoppedRequests_areTakenOnceAfterTheStepUp() {
        store.holdStoppedRequest("user-stopped", "POST /api/projects/GB-500/exports");
        store.holdStoppedRequest("user-stopped", "GET /api/customers/CUS-0012");
        store.holdStoppedRequest("user-stopped", "POST /api/projects/GB-500/exports");

        assertThat(store.takeVerifiedStoppedRequest("user-stopped", "POST /api/projects/GB-500/exports")).isFalse();
        store.verifyStoppedRequests("user-stopped", null);
        assertThat(store.takeVerifiedStoppedRequest("user-other", "POST /api/projects/GB-500/exports")).isFalse();
        assertThat(store.takeVerifiedStoppedRequest("user-stopped", "DELETE /api/projects/GB-500/exports")).isFalse();
        assertThat(store.takeVerifiedStoppedRequest("user-stopped", "POST /api/projects/GB-500/exports")).isTrue();
        // One request is taken for a step-up: the other stopped request is not taken after it.
        assertThat(store.takeVerifiedStoppedRequest("user-stopped", "GET /api/customers/CUS-0012")).isFalse();
        assertThat(store.takeVerifiedStoppedRequest("user-stopped", "POST /api/projects/GB-500/exports")).isFalse();
    }

    @Test
    @DisplayName("the step-up leaves out the request it learned, and a stop after it keeps the requests anew")
    void stoppedRequests_leaveOutTheLearnedRequestAndStartAnewAfterAStop() {
        store.holdStoppedRequest("user-stopped", "POST /api/a");
        store.verifyStoppedRequests("user-stopped", "POST /api/a");
        assertThat(store.takeVerifiedStoppedRequest("user-stopped", "POST /api/a")).isFalse();

        store.holdStoppedRequest("user-stopped", "POST /api/b");
        store.verifyStoppedRequests("user-stopped", null);
        // A stop after the verification belongs to a new challenge: what the step-up verified is not taken any more.
        store.holdStoppedRequest("user-stopped", "POST /api/c");
        assertThat(store.takeVerifiedStoppedRequest("user-stopped", "POST /api/b")).isFalse();
        assertThat(store.takeVerifiedStoppedRequest("user-stopped", "POST /api/c")).isFalse();
        store.verifyStoppedRequests("user-stopped", null);
        assertThat(store.takeVerifiedStoppedRequest("user-stopped", "POST /api/c")).isTrue();
    }

    @Test
    @DisplayName("the first requests a challenge stopped are kept, and they go with the user")
    void stoppedRequests_keepTheFirstOnesAndGoWithTheUser() {
        for (int index = 0; index < 25; index++) {
            store.holdStoppedRequest("user-stopped", "GET /api/items/" + index);
        }
        store.verifyStoppedRequests("user-stopped", null);
        assertThat(store.takeVerifiedStoppedRequest("user-stopped", "GET /api/items/24")).isFalse();
        assertThat(store.takeVerifiedStoppedRequest("user-stopped", "GET /api/items/0")).isTrue();

        store.holdStoppedRequest("user-stopped", "POST /api/a");
        store.verifyStoppedRequests("user-stopped", null);
        store.deleteUserData("user-stopped");
        assertThat(store.takeVerifiedStoppedRequest("user-stopped", "POST /api/a")).isFalse();
    }

    @Test
    @DisplayName("a held request waits, listed with the user's other held requests, until it is removed")
    void promotionLearning_isListedUntilRemoved() {
        store.holdPromotionLearning("user-held", "request-1", "{\"day\":\"2026-09-29\"}");
        store.holdPromotionLearning("user-held", "request-2", "{\"day\":\"2026-09-30\"}");
        store.holdPromotionLearning("user-other", "request-3", "{}");

        assertThat(store.promotionLearning("user-held")).isEqualTo(Map.of(
                "request-1", "{\"day\":\"2026-09-29\"}", "request-2", "{\"day\":\"2026-09-30\"}"));
        store.removePromotionLearning("user-held", List.of("request-1", "request-9"));
        assertThat(store.promotionLearning("user-held")).containsOnlyKeys("request-2");
        // The held requests are the user's data and go with it.
        store.deleteUserData("user-held");
        assertThat(store.promotionLearning("user-held")).isEmpty();
        assertThat(store.promotionLearning("user-other")).containsOnlyKeys("request-3");
    }

    @Test
    @DisplayName("each scope keeps as many observations as the capacity says, the oldest leaving first")
    void observations_keepTheConfiguredCapacity() {
        SecurityContextDataStore small = createStoreWithObservationCapacity(3);
        for (int index = 1; index <= 5; index++) {
            small.addWorkProfileObservation("tenant-a", "ivan", "observation-" + index);
            small.addRoleScopeObservation("tenant-a", "engineering", "scope-" + index);
        }

        assertThat(small.observationCapacity()).isEqualTo(3);
        assertThat(small.getRecentWorkProfileObservations("tenant-a", "ivan", 10))
                .containsExactly("observation-3", "observation-4", "observation-5");
        assertThat(small.getRecentRoleScopeObservations("tenant-a", "engineering", 10))
                .containsExactly("scope-3", "scope-4", "scope-5");
        // Without the setting a scope keeps the 5,000 it always kept.
        assertThat(store.observationCapacity()).isEqualTo(5_000);
    }

    @Test
    @DisplayName("a user's held requests in every tenant, and its agents', go with the user")
    void promotionLearning_inEveryTenantGoesWithTheUser() {
        store.holdPromotionLearning("tenant-a::gail", "request-1", "{}");
        store.holdPromotionLearning("tenant-b::gail::agent::agt-1", "request-2", "{}");
        store.holdPromotionLearning("tenant-a::hank", "request-3", "{}");

        store.deleteUserData("gail");

        assertThat(store.promotionLearning("tenant-a::gail")).isEmpty();
        assertThat(store.promotionLearning("tenant-b::gail::agent::agt-1")).isEmpty();
        assertThat(store.promotionLearning("tenant-a::hank")).containsOnlyKeys("request-3");
    }

    @Test
    @DisplayName("a session's records follow it to the id the container gives it; the old id keeps none")
    void moveSessionRecords_carriesTheSessionToItsNewId() {
        store.addSessionAction("session-old", "03:15 | MFA_LOGIN (multi-factor sign-in) | 10.0.0.1");
        store.addSessionDecision("session-old", "decision-1");
        store.addSessionNarrativeActionFamily("session-old", "EXPORT");
        store.addSessionProtectableAccess("session-old", "/api/projects/GB-500/exports");
        store.addSessionRequestInterval("session-old", 800L);
        store.setSessionStartedAt("session-old", 1_000L);
        store.setSessionLastRequestTime("session-old", 2_000L);
        store.setSessionPreviousPath("session-old", "/api/projects/GB-500/exports");
        // A record written under the new id before the move stays after the old id's records.
        store.addSessionAction("session-new", "03:18 | ZERO_TRUST_CHALLENGE_VERIFIED (step-up MFA in this session)");

        store.moveSessionRecords("session-old", "session-new");

        assertThat(store.getRecentSessionActions("session-new", 10)).containsExactly(
                "03:15 | MFA_LOGIN (multi-factor sign-in) | 10.0.0.1",
                "03:18 | ZERO_TRUST_CHALLENGE_VERIFIED (step-up MFA in this session)");
        assertThat(store.getRecentSessionDecisions("session-new", 10)).containsExactly("decision-1");
        assertThat(store.getRecentSessionNarrativeActionFamilies("session-new", 10)).containsExactly("EXPORT");
        assertThat(store.getRecentSessionProtectableAccesses("session-new", 10))
                .containsExactly("/api/projects/GB-500/exports");
        assertThat(store.getRecentSessionRequestIntervals("session-new", 10)).containsExactly(800L);
        assertThat(store.getSessionStartedAt("session-new")).isEqualTo(1_000L);
        assertThat(store.getSessionLastRequestTime("session-new")).isEqualTo(2_000L);
        assertThat(store.getSessionPreviousPath("session-new")).isEqualTo("/api/projects/GB-500/exports");
        assertThat(store.getRecentSessionActions("session-old", 10)).isEmpty();
        assertThat(store.getRecentSessionDecisions("session-old", 10)).isEmpty();
        assertThat(store.getRecentSessionProtectableAccesses("session-old", 10)).isEmpty();
        assertThat(store.getSessionStartedAt("session-old")).isNull();
        assertThat(store.getSessionPreviousPath("session-old")).isNull();
        // The new id remembers the ids the session had, newest first.
        assertThat(store.getSessionPreviousIds("session-new")).containsExactly("session-old");
        store.moveSessionRecords("session-new", "session-newer");
        assertThat(store.getSessionPreviousIds("session-newer")).containsExactly("session-new", "session-old");
        assertThat(store.getSessionPreviousIds("session-new")).isEmpty();
        assertThat(store.getSessionPreviousIds("session-unknown")).isEmpty();
    }

    @Test
    @DisplayName("the client a session first came from is kept once and follows the session to its new id")
    void sessionFirstClient_isKeptOnceAndFollowsTheSession() {
        store.setSessionFirstClientIfAbsent("session-first", "UA|WINDOWS|Chrome/140|10.40.12.0/24|CORPORATE");
        store.setSessionFirstClientIfAbsent("session-first", "UA|MAC|Safari/17|203.0.113.0/24|");

        assertThat(store.getSessionFirstClient("session-first"))
                .isEqualTo("UA|WINDOWS|Chrome/140|10.40.12.0/24|CORPORATE");
        store.moveSessionRecords("session-first", "session-second");
        assertThat(store.getSessionFirstClient("session-second"))
                .isEqualTo("UA|WINDOWS|Chrome/140|10.40.12.0/24|CORPORATE");
        assertThat(store.getSessionFirstClient("session-first")).isNull();
        assertThat(store.getSessionFirstClient("session-unknown")).isNull();
    }

    @Test
    @DisplayName("an account deletion is remembered for its retention, past the deletion of the user's data")
    void accountDeletion_isRememberedForItsRetention() {
        Instant deletedAt = Instant.ofEpochMilli(System.currentTimeMillis());
        store.recordAccountDeletion("user-deleted", deletedAt, Duration.ofMillis(1500));
        store.deleteUserData("user-deleted");

        assertThat(store.accountDeletedAt("user-deleted")).isEqualTo(deletedAt);
        assertThat(store.accountDeletedAt("user-other")).isNull();
        Awaitility.await()
                .atMost(Duration.ofSeconds(5))
                .pollInterval(Duration.ofMillis(100))
                .untilAsserted(() -> assertThat(store.accountDeletedAt("user-deleted"))
                        .as("the deletion is forgotten once its retention has passed")
                        .isNull());
    }

    @Test
    @DisplayName("sign-ins under names nobody has do not make the store grow")
    void loginFailures_aFloodOfNamesStaysWithinTheBound() {
        long now = System.currentTimeMillis();

        floodWithNames(now);

        assertThat(heldLoginFailureKeys()).isLessThanOrEqualTo(LoginFailureRecording.MAX_KEYS);
    }

    @Test
    @DisplayName("a name the flood pushed out reads as not known, never as no failures")
    void loginFailures_aNamePushedOutIsNotKnown() {
        long now = System.currentTimeMillis();
        store.recordLoginFailure("victim", null, now);
        store.recordLoginFailure("victim", null, now);
        store.recordLoginFailure("victim", null, now);
        passTime(Duration.ofSeconds(1));

        floodWithNames(now);

        assertThat(store.findRecentLoginFailures("victim", now - 60_000, now + 1_000)).isNull();
        assertThat(store.findRecentLoginFailures("never-seen", now - 60_000, now + 1_000)).isNull();
    }

    @Test
    @DisplayName("a failure after the flood is counted: the latest failures stay")
    void loginFailures_theLatestFailuresStay() {
        long now = System.currentTimeMillis();
        floodWithNames(now);
        passTime(Duration.ofSeconds(1));

        store.recordLoginFailure("victim", null, now + 1);

        assertThat(store.findRecentLoginFailures("victim", now - 60_000, now + 1_000)).isEqualTo(1);
    }

    @Test
    @DisplayName("once a window has passed since a name was pushed out, no record means no failures again")
    void loginFailures_theWindowEndsWhatTheFloodMadeUnknown() {
        long now = System.currentTimeMillis();
        floodWithNames(now);

        passTime(Duration.ofMinutes(11));

        assertThat(store.findRecentLoginFailures("never-seen", now, now + 1_000)).isZero();
    }

    @Test
    @DisplayName("the failures of a name keep to their bound, the latest ones staying")
    void loginFailures_oneNameKeepsToItsBound() {
        long now = System.currentTimeMillis();
        for (int failure = 0; failure < LoginFailureRecording.MAX_PER_KEY + 25; failure++) {
            store.recordLoginFailure("hammered", null, now + failure);
        }

        assertThat(store.findRecentLoginFailures("hammered", now, now + 2 * LoginFailureRecording.MAX_PER_KEY))
                .isEqualTo(LoginFailureRecording.MAX_PER_KEY);
        assertThat(store.findRecentLoginFailures("hammered", now, now + 24)).isZero();
    }

    @Test
    @DisplayName("a failed sign-in leaves with its window, its key and the order of the keys alike")
    void loginFailures_expireWithTheirWindow() {
        store.recordLoginFailure("passing", "203.0.113.20", System.currentTimeMillis());
        assertThat(heldLoginFailureKeys()).isPositive();

        passTime(Duration.ofMinutes(11));

        assertThat(heldLoginFailureKeys()).isZero();
    }

    @Test
    @DisplayName("every spelling of a name counts as one person, as a decision of the name reaches them all")
    void loginFailures_everySpellingIsOneName() {
        long now = System.currentTimeMillis();
        store.recordLoginFailure("Alice", null, now);
        store.recordLoginFailure("ALICE ", null, now);
        store.recordLoginFailure("alice", null, now);

        assertThat(store.findRecentLoginFailures("aLiCe", now - 60_000, now + 1_000)).isEqualTo(3);
        assertThat(store.getRecentLoginFailureCount("ALICE", null, now - 60_000, now + 1_000)).isEqualTo(3);
    }

    @Test
    @DisplayName("deleting a user removes the failures of the user's name, whatever its spelling or form")
    void deleteUserData_removesTheFailuresOfTheName() {
        long now = System.currentTimeMillis();
        store.recordLoginFailure("Carol", null, now);
        String moved = ZeroTrustUserKey.person("console::mallory");
        store.recordLoginFailure(moved, null, now);

        store.deleteUserData("carol");
        store.deleteUserData("console::mallory");

        assertThat(store.findRecentLoginFailures("Carol", now - 60_000, now + 1_000)).isZero();
        assertThat(store.findRecentLoginFailures(moved, now - 60_000, now + 1_000)).isZero();
        assertThat(heldLoginFailureKeys()).isZero();
    }

    private void floodWithNames(long now) {
        for (int name = 0; name < LoginFailureRecording.MAX_KEYS + 50; name++) {
            store.recordLoginFailure("nobody-" + name, null, now);
        }
    }

    @Test
    @DisplayName("deleting a user removes its records in every tenant and keeps other users and shared scopes")
    void deleteUserData_removesOnlyThatUser() {
        long now = System.currentTimeMillis();
        for (String user : new String[]{"carol", "dave"}) {
            store.addWorkProfileObservation(null, user, "{\"path\":\"/documents\"}");
            store.addWorkProfileObservation("tenant-a", user, "{\"path\":\"/exports\"}");
            store.addPermissionChangeObservation("tenant-a", user, "{\"role\":\"ENGINEER\"}");
            store.setAuthorizationScopeState("tenant-a", user, "{\"scope\":\"engineering\"}");
            store.markMfaVerified(user);
            store.recordLoginFailure(user, null, now);
        }
        store.addRoleScopeObservation("tenant-a", "engineering", "{\"user\":\"carol\"}");

        store.deleteUserData("carol");

        assertThat(store.getRecentWorkProfileObservations(null, "carol", 10)).isEmpty();
        assertThat(store.getRecentWorkProfileObservations("tenant-a", "carol", 10)).isEmpty();
        assertThat(store.getRecentPermissionChangeObservations("tenant-a", "carol", 10)).isEmpty();
        assertThat(store.getAuthorizationScopeState("tenant-a", "carol")).isNull();
        assertThat(store.isMfaVerified("carol")).isFalse();
        assertThat(store.getRecentLoginFailureCount("carol", null, now - 5_000, now + 5_000)).isZero();
        assertThat(store.getRecentWorkProfileObservations("tenant-a", "dave", 10)).isNotEmpty();
        assertThat(store.isMfaVerified("dave")).isTrue();
        assertThat(store.getRecentRoleScopeObservations("tenant-a", "engineering", 10)).isNotEmpty();
    }

    @Test
    @DisplayName("deleting a user removes what the agents acting for it learned, in every tenant")
    void deleteUserData_removesTheLearningOfTheAgentsActingForTheUser() {
        store.addWorkProfileObservation(null, "erin::agent::agt-1", "{\"path\":\"/documents\"}");
        store.addWorkProfileObservation("tenant-a", "erin::agent::agt-2", "{\"path\":\"/exports\"}");
        store.addWorkProfileObservation("tenant-a", "frank::agent::agt-1", "{\"path\":\"/exports\"}");
        store.holdPromotionLearning("erin::agent::agt-1", "request-1", "{}");
        store.holdPromotionLearning("frank::agent::agt-1", "request-2", "{}");

        store.deleteUserData("erin");

        assertThat(store.getRecentWorkProfileObservations(null, "erin::agent::agt-1", 10)).isEmpty();
        assertThat(store.getRecentWorkProfileObservations("tenant-a", "erin::agent::agt-2", 10)).isEmpty();
        assertThat(store.promotionLearning("erin::agent::agt-1")).isEmpty();
        assertThat(store.getRecentWorkProfileObservations("tenant-a", "frank::agent::agt-1", 10)).hasSize(1);
        assertThat(store.promotionLearning("frank::agent::agt-1")).hasSize(1);
    }

    @Test
    @DisplayName("deleting a user leaves what an agent that bears the user's name learned")
    void deleteUserData_leavesTheAgentOfThatName() {
        store.addWorkProfileObservation("tenant-a", "ivy", "{\"path\":\"/documents\"}");
        store.addWorkProfileObservation(null, "erin::agent::ivy", "{\"path\":\"/documents\"}");
        store.addWorkProfileObservation("tenant-a", "erin::agent::ivy", "{\"path\":\"/exports\"}");
        store.addPermissionChangeObservation("tenant-a", "erin::agent::ivy", "{\"role\":\"SCOPE_READ\"}");
        store.setAuthorizationScopeState("tenant-a", "erin::agent::ivy", "{\"scope\":\"read\"}");
        store.holdPromotionLearning("tenant-a::ivy", "request-1", "{}");
        store.holdPromotionLearning("tenant-a::erin::agent::ivy", "request-2", "{}");

        store.deleteUserData("ivy");

        assertThat(store.getRecentWorkProfileObservations("tenant-a", "ivy", 10)).isEmpty();
        assertThat(store.promotionLearning("tenant-a::ivy")).isEmpty();
        assertThat(store.getRecentWorkProfileObservations(null, "erin::agent::ivy", 10)).hasSize(1);
        assertThat(store.getRecentWorkProfileObservations("tenant-a", "erin::agent::ivy", 10)).hasSize(1);
        assertThat(store.getRecentPermissionChangeObservations("tenant-a", "erin::agent::ivy", 10)).hasSize(1);
        assertThat(store.getAuthorizationScopeState("tenant-a", "erin::agent::ivy")).isNotNull();
        assertThat(store.promotionLearning("tenant-a::erin::agent::ivy")).hasSize(1);
    }

    @Test
    @DisplayName("deleting a user named as an agent's key takes what the user left and leaves what the agent learned")
    void deleteUserData_ofAUserNamedAsAnAgentsKeyLeavesTheAgent() {
        String name = "erin::agent::agt-1";
        String own = ZeroTrustUserKey.person(name);
        store.addWorkProfileObservation("tenant-a", name, "{\"path\":\"/documents\"}");
        store.setAuthorizationScopeState("tenant-a", name, "{\"scope\":\"read\"}");
        store.holdPromotionLearning(name, "request-1", "{}");
        store.addWorkProfileObservation("tenant-a", own, "{\"path\":\"/exports\"}");
        store.setAuthorizationScopeState("tenant-a", own, "{\"scope\":\"write\"}");
        store.holdPromotionLearning(own, "request-2", "{}");
        store.setLastRequestTime(name, 1_000L);

        store.deleteUserData(name);

        assertThat(store.getRecentWorkProfileObservations("tenant-a", own, 10)).isEmpty();
        assertThat(store.getAuthorizationScopeState("tenant-a", own)).isNull();
        assertThat(store.promotionLearning(own)).isEmpty();
        assertThat(store.getLastRequestTime(name)).as("what is kept under the name goes with the user").isNull();
        assertThat(store.getRecentWorkProfileObservations("tenant-a", name, 10)).hasSize(1);
        assertThat(store.getAuthorizationScopeState("tenant-a", name)).isNotNull();
        assertThat(store.promotionLearning(name)).hasSize(1);
    }

    @Test
    @DisplayName("deleting a user removes the authorization state of the agents acting for it")
    void deleteUserData_removesTheAuthorizationStateOfTheAgentsActingForTheUser() {
        store.addPermissionChangeObservation(null, "erin::agent::agt-1", "{\"role\":\"SCOPE_READ\"}");
        store.addPermissionChangeObservation("tenant-a", "erin::agent::agt-2", "{\"role\":\"SCOPE_READ\"}");
        store.setAuthorizationScopeState("tenant-a", "erin::agent::agt-1", "{\"scope\":\"read\"}");
        store.setAuthorizationScopeState("tenant-a", "frank::agent::agt-1", "{\"scope\":\"read\"}");

        store.deleteUserData("erin");

        assertThat(store.getRecentPermissionChangeObservations(null, "erin::agent::agt-1", 10)).isEmpty();
        assertThat(store.getRecentPermissionChangeObservations("tenant-a", "erin::agent::agt-2", 10)).isEmpty();
        assertThat(store.getAuthorizationScopeState("tenant-a", "erin::agent::agt-1")).isNull();
        assertThat(store.getAuthorizationScopeState("tenant-a", "frank::agent::agt-1")).isNotNull();
    }

    @Test
    @DisplayName("a learning quarantine is kept, listed and released per scope")
    void learningQuarantine_isKeptListedAndReleased() {
        store.setLearningQuarantined("agent:agt-1", true);
        store.setLearningQuarantined("delegation:dlg-1", true);

        assertThat(store.learningQuarantined("agent:agt-1")).isTrue();
        assertThat(store.learningQuarantined("agent:agt-2")).isFalse();
        assertThat(store.learningQuarantineScopes()).containsExactlyInAnyOrder("agent:agt-1", "delegation:dlg-1");

        store.setLearningQuarantined("agent:agt-1", false);

        assertThat(store.learningQuarantined("agent:agt-1")).isFalse();
        assertThat(store.learningQuarantineScopes()).containsExactly("delegation:dlg-1");
    }

    @Test
    @DisplayName("a store with no earlier key to carry a quarantine from adds nothing and keeps what it has")
    void carryOverLearningQuarantine_withoutAnEarlierKeyAddsNothing() {
        store.setLearningQuarantined("agent:agt-1", true);

        assertThat(store.carryOverLearningQuarantine()).isZero();
        assertThat(store.carryOverLearningQuarantine()).isZero();

        assertThat(store.learningQuarantineScopes()).containsExactly("agent:agt-1");
    }

    @Test
    @DisplayName("deleting an agent's learning removes its observations under every learning key only")
    void deleteAgentLearning_removesOnlyThatAgentsObservations() {
        store.addWorkProfileObservation(null, "carol::agent::agt-1", "{\"path\":\"/documents\"}");
        store.addWorkProfileObservation("tenant-a", "dave::agent::agt-1", "{\"path\":\"/exports\"}");
        store.addWorkProfileObservation("tenant-a", "carol::agent::agt-10", "{\"path\":\"/exports\"}");
        store.addWorkProfileObservation("tenant-a", "carol", "{\"path\":\"/exports\"}");

        assertThat(store.deleteAgentLearning("agt-1")).isEqualTo(2);

        assertThat(store.getRecentWorkProfileObservations(null, "carol::agent::agt-1", 10)).isEmpty();
        assertThat(store.getRecentWorkProfileObservations("tenant-a", "dave::agent::agt-1", 10)).isEmpty();
        assertThat(store.getRecentWorkProfileObservations("tenant-a", "carol::agent::agt-10", 10)).hasSize(1);
        assertThat(store.getRecentWorkProfileObservations("tenant-a", "carol", 10)).hasSize(1);
    }

    @Test
    @DisplayName("a value read past its TTL is gone at once, before any sweep; what is true of the whole session stays as long as its decisions")
    void z16_aValueReadPastItsTtlIsGone() {
        store.setSessionStartedAt("session-before", 1_000L);
        store.setSessionFirstClientIfAbsent("session-before", "UA|WINDOWS|Chrome/140|10.40.12.0/24|CORPORATE");
        store.addSessionDecision("session-before", "decision");
        store.moveSessionRecords("session-before", "session-idle");
        store.recordSessionLastRequest("session-idle", 1_000L, "/api/a");
        store.addSessionProtectableAccess("session-idle", "/api/a", 1_000L);
        store.setLastRequestTime("user-idle", 1_000L);
        store.setPreviousPath("user-idle", "/api/a");
        store.setAuthorizationScopeState("tenant-a", "user-idle", "{\"scope\":\"read\"}");

        passTime(Duration.ofMinutes(10).plusSeconds(1));

        assertThat(store.getSessionLastRequestTime("session-idle")).isNull();
        assertThat(store.getSessionPreviousPath("session-idle")).isNull();
        assertThat(store.getRecentSessionProtectableAccesses("session-idle", 10)).isEmpty();
        assertThat(store.getLastRequestTime("user-idle")).isNull();
        assertThat(store.getPreviousPath("user-idle")).isNull();
        assertThat(store.peekAuthorizationScopeState("tenant-a", "user-idle")).isEqualTo("{\"scope\":\"read\"}");
        assertThat(store.getRecentSessionDecisions("session-idle", 10)).containsExactly("decision");
        assertThat(store.getSessionStartedAt("session-idle")).isEqualTo(1_000L);
        assertThat(store.getSessionFirstClient("session-idle"))
                .isEqualTo("UA|WINDOWS|Chrome/140|10.40.12.0/24|CORPORATE");
        assertThat(store.getSessionPreviousIds("session-idle")).containsExactly("session-before");

        passTime(Duration.ofHours(24).plusSeconds(1));

        assertThat(store.getRecentSessionDecisions("session-idle", 10)).isEmpty();
        assertThat(store.getSessionStartedAt("session-idle")).isNull();
        assertThat(store.getSessionFirstClient("session-idle")).isNull();
        assertThat(store.getSessionPreviousIds("session-idle")).isEmpty();

        passTime(Duration.ofDays(30));

        assertThat(store.peekAuthorizationScopeState("tenant-a", "user-idle")).isNull();
        assertThat(store.getAuthorizationScopeState("tenant-a", "user-idle")).isNull();
    }

    @Test
    @DisplayName("a read that refreshes a value keeps it only while it lives")
    void z16_aRefreshingReadKeepsAValueOnlyWhileItLives() {
        store.setSessionStartedAt("session-read", 1_000L);

        passTime(Duration.ofHours(23));
        assertThat(store.getSessionStartedAt("session-read")).isEqualTo(1_000L);
        passTime(Duration.ofHours(23));
        assertThat(store.getSessionStartedAt("session-read")).isEqualTo(1_000L);
        passTime(Duration.ofHours(24).plusSeconds(1));

        assertThat(store.getSessionStartedAt("session-read")).isNull();
        assertThat(store.getSessionStartedAt("session-read")).isNull();
    }

    @Test
    @DisplayName("a write past the TTL starts anew; what expired is neither read nor taken")
    void z16_aWritePastTheTtlStartsAnew() {
        store.addSessionDecision("session-gone", "decision-old");
        store.addSessionNarrativeActionFamily("session-gone", "READ", 1_000L);
        store.trackUserSession("user-gone", "session-old");
        store.holdPromotionLearning("user-gone", "request-old", "{}");
        store.holdVerificationLearning("user-gone", "request-old", "{}");
        store.addWorkProfileObservation("tenant-a", "user-gone", "observation-old");

        passTime(Duration.ofDays(30).plusSeconds(1));

        assertThat(store.takeVerificationLearning("user-gone", "request-old")).isNull();
        store.addSessionDecision("session-gone", "decision-new");
        store.addSessionNarrativeActionFamily("session-gone", "EXPORT", 2_000L);
        store.trackUserSession("user-gone", "session-new");
        store.holdPromotionLearning("user-gone", "request-new", "{}");
        store.addWorkProfileObservation("tenant-a", "user-gone", "observation-new");

        assertThat(store.getRecentSessionDecisions("session-gone", 10)).containsExactly("decision-new");
        assertThat(store.getRecentSessionNarrativeActionFamilies("session-gone", 10)).containsExactly("EXPORT");
        assertThat(store.getUserSessions("user-gone")).containsExactly("session-new");
        assertThat(store.promotionLearning("user-gone")).containsOnlyKeys("request-new");
        assertThat(store.getRecentWorkProfileObservations("tenant-a", "user-gone", 10))
                .containsExactly("observation-new");
    }

    @Test
    @DisplayName("keeping a session's first client again changes nothing, not even its TTL")
    void z16_keepingTheFirstClientAgainDoesNotExtendIt() {
        store.setSessionFirstClientIfAbsent("session-first-ttl", "UA|WINDOWS|Chrome/140|10.40.12.0/24|CORPORATE");
        passTime(Duration.ofHours(14));
        store.setSessionFirstClientIfAbsent("session-first-ttl", "UA|MAC|Safari/17|203.0.113.0/24|");
        passTime(Duration.ofHours(11));

        assertThat(store.getSessionFirstClient("session-first-ttl")).isNull();
    }

    @Test
    @DisplayName("an earlier request recorded late changes nothing, not even the last request's TTL")
    void z16_anEarlierRequestRecordedLateDoesNotExtendTheLastRequest() {
        store.recordSessionLastRequest("session-late", 2_000L, "/api/b");
        passTime(Duration.ofMinutes(6));
        store.recordSessionLastRequest("session-late", 1_000L, "/api/a");
        passTime(Duration.ofMinutes(5));

        assertThat(store.getSessionLastRequestTime("session-late")).isNull();
        assertThat(store.getSessionPreviousPath("session-late")).isNull();
    }

    @Test
    @DisplayName("a value the new id holds keeps its TTL when the session moves; one moved to it starts anew")
    void z16_aValueTheNewIdHoldsKeepsItsTtlWhenTheSessionMoves() {
        store.setSessionLastRequestTime("session-to", 5_000L);
        store.setSessionLastRequestTime("session-from", 2_000L);
        store.setSessionPreviousPath("session-from", "/api/a");
        passTime(Duration.ofMinutes(6));
        store.moveSessionRecords("session-from", "session-to");
        passTime(Duration.ofMinutes(5));

        assertThat(store.getSessionLastRequestTime("session-to")).isNull();
        assertThat(store.getSessionLastRequestTime("session-from")).isNull();
        assertThat(store.getSessionPreviousPath("session-to")).isEqualTo("/api/a");
    }

    @Test
    @DisplayName("the outcome of a verification is kept for a day")
    void z16_aVerificationOutcomeIsKeptForADay() {
        store.recordVerificationOutcome("event-outcome", "verified by step-up");

        passTime(Duration.ofHours(23));
        assertThat(store.verificationOutcome("event-outcome")).isEqualTo("verified by step-up");
        passTime(Duration.ofHours(1).plusSeconds(1));

        assertThat(store.verificationOutcome("event-outcome")).isNull();
    }

    @Test
    @DisplayName("a processing claim is a thirty-minute lease; past it the event can be claimed again")
    void z16_aProcessingClaimLapsesAfterThirtyMinutes() {
        SecurityContextDataStore.EventProcessingLease first = store.claimEventProcessingLease("event-lease");
        assertThat(first.claim()).isEqualTo(SecurityContextDataStore.EventProcessingClaim.ACQUIRED);

        passTime(Duration.ofMinutes(29));
        assertThat(store.claimEventProcessing("event-lease"))
                .isEqualTo(SecurityContextDataStore.EventProcessingClaim.IN_FLIGHT);
        passTime(Duration.ofMinutes(1).plusSeconds(1));

        SecurityContextDataStore.EventProcessingLease second = store.claimEventProcessingLease("event-lease");
        assertThat(second.claim()).isEqualTo(SecurityContextDataStore.EventProcessingClaim.ACQUIRED);
        assertThat(store.isEventProcessingOwner("event-lease", first.ownerToken())).isFalse();
        assertThat(store.markEventProcessed("event-lease", first.ownerToken())).isFalse();
        assertThat(store.releaseEventProcessing("event-lease", first.ownerToken())).isFalse();
        assertThat(store.isEventProcessingOwner("event-lease", second.ownerToken())).isTrue();
        assertThat(store.markEventProcessed("event-lease", second.ownerToken())).isTrue();
        assertThat(store.claimEventProcessing("event-lease"))
                .isEqualTo(SecurityContextDataStore.EventProcessingClaim.PROCESSED);

        passTime(Duration.ofHours(24).plusSeconds(1));
        assertThat(store.claimEventProcessing("event-lease"))
                .isEqualTo(SecurityContextDataStore.EventProcessingClaim.ACQUIRED);
    }

    @Test
    @DisplayName("a user's held records are not capped by count")
    void z16_aUsersHeldRecordsAreNotCappedByCount() {
        for (int request = 0; request < 60; request++) {
            store.holdVerificationLearning("user-many", "request-" + request, "{}");
        }
        for (int request = 0; request < 250; request++) {
            store.holdPromotionLearning("user-many", "promotion-" + request, "{}");
        }

        assertThat(store.takeVerificationLearning("user-many", "request-0")).isEqualTo("{}");
        assertThat(store.takeVerificationLearning("user-many", "request-59")).isEqualTo("{}");
        assertThat(store.promotionLearning("user-many")).hasSize(250).containsKeys("promotion-0", "promotion-249");
    }

    /**
     * A logout or a forced logout removes nothing of the context store in either store. The records of a
     * session that ended are read by that session only, and what the user's aggregates count (the session's decisions
     * and its place among the user's sessions) is not reduced by signing out: each record goes with its own TTL.
     */
    @Test
    @DisplayName("a session's records and the user's session list stay until their own TTL")
    void z16_aSessionsRecordsAndTheUsersSessionListStayUntilTheirTtl() {
        store.trackUserSession("user-logout", "session-logout");
        store.addSessionDecision("session-logout", "decision-1");
        store.addSessionAction("session-logout", "03:15 | MFA_LOGIN (multi-factor sign-in) | 10.0.0.1");
        store.setSessionRisk("session-logout", 0.4);

        passTime(Duration.ofMinutes(59));
        assertThat(holdsSessionRisk("session-logout")).isTrue();
        passTime(Duration.ofMinutes(1).plusSeconds(1));
        assertThat(holdsSessionRisk("session-logout")).as("a session's risk is kept an hour").isFalse();

        passTime(Duration.ofHours(22));
        assertThat(store.getUserSessions("user-logout")).containsExactly("session-logout");
        assertThat(store.getRecentSessionDecisions("session-logout", 10)).containsExactly("decision-1");
        assertThat(store.getRecentSessionActions("session-logout", 10))
                .containsExactly("03:15 | MFA_LOGIN (multi-factor sign-in) | 10.0.0.1");
        passTime(Duration.ofHours(1));
        assertThat(store.getRecentSessionDecisions("session-logout", 10)).as("a session's records a day").isEmpty();
        assertThat(store.getRecentSessionActions("session-logout", 10)).isEmpty();
        assertThat(store.getUserSessions("user-logout")).containsExactly("session-logout");

        passTime(Duration.ofDays(6));
        assertThat(store.getUserSessions("user-logout")).as("the user's session list seven days").isEmpty();
    }
}
