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
package io.contexa.contexacore.autonomous;

import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.SecurityEventContext;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.processor.ProcessingResult;
import io.contexa.contexacore.autonomous.service.impl.SecurityMonitoringService;
import io.contexa.contexacore.autonomous.store.InMemorySecurityContextDataStore;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustCoverageCounter;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.mockito.ArgumentCaptor;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * What one user may hold of the analysis, what comes first when the engine is behind, and how the engine
 * tells that it is behind.
 */
@Timeout(value = 60, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class SecurityPlaneAgentFairShareTest {

    private final SecurityMonitoringService monitor = mock(SecurityMonitoringService.class);
    private final SecurityEventProcessor processor = mock(SecurityEventProcessor.class);
    private final SecurityPlaneProperties properties = new SecurityPlaneProperties();
    private final ExecutorService analysis = Executors.newCachedThreadPool();
    private final CountDownLatch release = new CountDownLatch(1);
    private final List<String> analysed = new CopyOnWriteArrayList<>();
    private final AtomicReference<Boolean> modelDecides = new AtomicReference<>(true);
    private SecurityMonitoringService.SecurityEventBatchProcessor batches;
    private SecurityPlaneAgent agent;

    @BeforeEach
    void setUp() {
        when(processor.process(any(SecurityEvent.class))).thenAnswer(call -> {
            SecurityEvent event = call.getArgument(0);
            analysed.add(event.getEventId());
            release.await();
            SecurityEventContext context = SecurityEventContext.builder().securityEvent(event)
                    .processingStatus(SecurityEventContext.ProcessingStatus.COMPLETED).build();
            context.addMetadata("processingResult", ProcessingResult.builder().success(true).action("ALLOW")
                    .llmDecisionPresent(modelDecides.get()).build());
            return context;
        });
        agent = new SecurityPlaneAgent(monitor, new InMemorySecurityContextDataStore(), mock(CentralAuditFacade.class),
                processor, properties, analysis);
        agent.initialize();
        agent.start();
        ArgumentCaptor<SecurityMonitoringService.SecurityEventBatchProcessor> captor =
                ArgumentCaptor.forClass(SecurityMonitoringService.SecurityEventBatchProcessor.class);
        verify(monitor).setBatchProcessor(captor.capture());
        batches = captor.getValue();
    }

    @AfterEach
    void tearDown() {
        release.countDown();
        agent.shutdown();
        analysis.shutdownNow();
    }

    private static SecurityEvent request(String user, String session) {
        return event(user, session, "AUTHORIZATION");
    }

    private static SecurityEvent event(String user, String session, String category) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("zerotrust.category", category);
        return SecurityEvent.builder().eventId(UUID.randomUUID().toString()).userId(user).sessionId(session)
                .sourceIp("10.0.0.1").metadata(metadata).build();
    }

    private void sessions(String user, int count) {
        List<SecurityEvent> events = new ArrayList<>();
        for (int session = 0; session < count; session++) {
            events.add(request(user, "session-" + session));
        }
        batches.processBatch(events);
    }

    // ----- what one user may hold -----

    @Test
    @DisplayName("One user holds no more than the share however many sessions it opens")
    void oneUserHoldsNoMoreThanTheShareHoweverManySessionsItOpens() {
        sessions("flooder", SecurityPlaneAgent.USER_SHARE + 20);

        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(SecurityPlaneAgent.USER_SHARE));
        assertThat(agent.analysesInProgress()).isEqualTo(SecurityPlaneAgent.USER_SHARE);
    }

    @Test
    @DisplayName("Another user is not held back by that share")
    void anotherUserIsNotHeldBackByThatShare() {
        sessions("flooder", SecurityPlaneAgent.USER_SHARE + 20);

        batches.processBatch(List.of(request("quiet", "session-1")));

        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(SecurityPlaneAgent.USER_SHARE + 1));
    }

    @Test
    @DisplayName("A request past the share is kept in its session and not analysed")
    void aRequestPastTheShareIsKeptInItsSessionAndNotAnalysed() {
        SecurityPlaneAgent.QueuedEventRecheck recheck = mock(SecurityPlaneAgent.QueuedEventRecheck.class);
        agent.setQueuedEventRecheck(recheck);
        ZeroTrustCoverageCounter coverage = new ZeroTrustCoverageCounter(null, "node", null);
        agent.setCoverageCounter(coverage);

        sessions("flooder", SecurityPlaneAgent.USER_SHARE + 2);

        Awaitility.await().untilAsserted(() -> verify(recheck, times(2)).leftOut(any()));
        // Each protected call past the share is a skip of its own.
        assertThat(coverage.pendingSkipped(ZeroTrustCoverageCounter.PAST_THE_USERS_SHARE)).isEqualTo(2);
    }

    @Test
    @DisplayName("A sign in is analysed past the share")
    void aSignInIsAnalysedPastTheShare() {
        sessions("flooder", SecurityPlaneAgent.USER_SHARE);

        batches.processBatch(List.of(event("flooder", "session-new", "AUTHENTICATION")));

        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(SecurityPlaneAgent.USER_SHARE + 1));
    }

    @Test
    @DisplayName("An agents event is not left out")
    void anAgentsEventIsNotLeftOut() {
        List<SecurityEvent> events = new ArrayList<>();
        for (int session = 0; session < SecurityPlaneAgent.USER_SHARE + 2; session++) {
            SecurityEvent event = request("owner", "session-" + session);
            event.addMetadata("executionSubjectKind", "AUTONOMOUS_AGENT");
            events.add(event);
        }

        batches.processBatch(events);

        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(SecurityPlaneAgent.USER_SHARE + 2));
    }

    @Test
    @DisplayName("The share comes back when an analysis ends")
    void theShareComesBackWhenAnAnalysisEnds() {
        sessions("flooder", SecurityPlaneAgent.USER_SHARE);
        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(SecurityPlaneAgent.USER_SHARE));

        release.countDown();

        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isZero());
        batches.processBatch(List.of(request("flooder", "session-later")));
        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(SecurityPlaneAgent.USER_SHARE + 1));
        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isZero());
    }

    @Test
    @DisplayName("A synchronous request past the share is told there is no room")
    void aSynchronousRequestPastTheShareIsToldThereIsNoRoom() throws Exception {
        for (int call = 0; call < SecurityPlaneAgent.USER_SHARE; call++) {
            agent.processSecurityEventOffThread(request("flooder", "session-" + call));
        }

        CompletableFuture<SecurityEventContext> past =
                agent.processSecurityEventOffThread(request("flooder", "session-past"));

        assertThatThrownBy(() -> past.get(5, TimeUnit.SECONDS)).isInstanceOf(ExecutionException.class)
                .hasCauseInstanceOf(RejectedExecutionException.class);
    }

    // ----- a session already in line -----

    /**
     * What waits behind a decision costs that decision and no turn of its own: a request of a session that has an
     * analysis in line or running is kept in its session at once, without a place in the line, so that the line holds
     * a place for each session and the first decision of the next session is not turned away by the requests behind
     * the first one.
     */
    @Test
    @DisplayName("A request of a session that is already in line takes no place in the line")
    void aRequestOfASessionThatIsAlreadyInLineTakesNoPlaceInTheLine() {
        SecurityPlaneAgent.QueuedEventRecheck recheck = mock(SecurityPlaneAgent.QueuedEventRecheck.class);
        agent.setQueuedEventRecheck(recheck);
        ZeroTrustCoverageCounter coverage = new ZeroTrustCoverageCounter(null, "node", null);
        agent.setCoverageCounter(coverage);

        batches.processBatch(List.of(request("alice", "session-1"), request("alice", "session-1"),
                request("alice", "session-1")));

        Awaitility.await().untilAsserted(() -> verify(recheck, times(2)).leftOut(any()));
        assertThat(coverage.pendingSkipped(ZeroTrustCoverageCounter.SESSION_ALREADY_IN_LINE)).isEqualTo(2);
        assertThat(agent.analysesInProgress()).isEqualTo(1);
        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(1));
    }

    @Test
    @DisplayName("A request of another session of the user still takes its place")
    void aRequestOfAnotherSessionOfTheUserStillTakesItsPlace() {
        batches.processBatch(List.of(request("alice", "session-1"), request("alice", "session-2"),
                request("alice", "session-3")));

        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(3));
        assertThat(agent.analysesInProgress()).isEqualTo(3);
    }

    /** The analysis in line may end in an ALLOW, which does not answer a high-risk call: the call waits for its turn. */
    @Test
    @DisplayName("A high risk call of a session in line keeps a turn of its own")
    void aHighRiskCallOfASessionInLineKeepsATurnOfItsOwn() {
        SecurityEvent export = request("alice", "session-1");
        SecurityPlaneAgent.QueuedEventRecheck recheck = mock(SecurityPlaneAgent.QueuedEventRecheck.class);
        when(recheck.analysedOnItsOwn(any())).thenAnswer(call -> call.getArgument(0) == export);
        agent.setQueuedEventRecheck(recheck);

        batches.processBatch(List.of(request("alice", "session-1"), export, request("alice", "session-1")));

        Awaitility.await().untilAsserted(() -> verify(recheck, times(1)).leftOut(any()));
        assertThat(agent.analysesInProgress()).isEqualTo(2);
        release.countDown();
        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(2));
    }

    @Test
    @DisplayName("The session takes a place again when its analysis is over")
    void theSessionTakesAPlaceAgainWhenItsAnalysisIsOver() {
        batches.processBatch(List.of(request("alice", "session-1")));
        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(1));

        release.countDown();
        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isZero());
        batches.processBatch(List.of(request("alice", "session-1")));

        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(2));
    }

    @Test
    @DisplayName("A sign in and an agents event of a session in line are analysed as before")
    void aSignInAndAnAgentsEventOfASessionInLineAreAnalysedAsBefore() {
        batches.processBatch(List.of(request("alice", "session-1")));
        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(1));

        SecurityEvent agentEvent = request("alice", "session-1");
        agentEvent.addMetadata("executionSubjectKind", "AUTONOMOUS_AGENT");
        batches.processBatch(List.of(event("alice", "session-1", "AUTHENTICATION"), agentEvent));

        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isEqualTo(3));
    }

    private static SecurityEvent inContext(SecurityEvent event, String contextBindingHash) {
        event.addMetadata("contextBindingHash", contextBindingHash);
        return event;
    }

    /**
     * A decision is bound to the context it was made in, so what waits ahead of a request answers it only when it came from
     * the same context: the request of a session that changed its place or its browser is no repeat of it and is analysed.
     */
    @Test
    @DisplayName("A request of a session in line from another context is analysed")
    void aRequestOfASessionInLineFromAnotherContextIsAnalysed() {
        SecurityPlaneAgent.QueuedEventRecheck recheck = mock(SecurityPlaneAgent.QueuedEventRecheck.class);
        agent.setQueuedEventRecheck(recheck);

        batches.processBatch(List.of(inContext(request("alice", "session-1"), "home"),
                inContext(request("alice", "session-1"), "home"),
                inContext(request("alice", "session-1"), "elsewhere")));

        Awaitility.await().untilAsserted(() -> verify(recheck, times(1)).leftOut(any()));
        assertThat(agent.analysesInProgress()).isEqualTo(2);
    }

    @Test
    @DisplayName("The context takes its place again when its analysis is over")
    void theContextTakesItsPlaceAgainWhenItsAnalysisIsOver() {
        batches.processBatch(List.of(inContext(request("alice", "session-1"), "home")));
        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(1));

        release.countDown();
        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isZero());
        batches.processBatch(List.of(inContext(request("alice", "session-1"), "home")));

        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(2));
    }

    /**
     * An event that comes back to be tried again is the analysis itself and no repeat of another: it is not left out
     * because the session still holds the place its first try had, which it does for a moment after that try gave it up.
     */
    @Test
    @DisplayName("An event deferred to be tried again is not left out by the session that still holds its place")
    void anEventDeferredToBeTriedAgainIsNotLeftOutByTheSessionThatStillHoldsItsPlace() {
        SecurityPlaneAgent.QueuedEventRecheck recheck = mock(SecurityPlaneAgent.QueuedEventRecheck.class);
        agent.setQueuedEventRecheck(recheck);
        SecurityEvent retry = request("alice", "session-1");
        retry.addMetadata("deferredCount", 1);

        batches.processBatch(List.of(request("alice", "session-1"), retry));

        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isEqualTo(2));
        verify(recheck, never()).leftOut(any());
    }

    @Test
    @DisplayName("An event asked about again is not left out by the session in line")
    void anEventAskedAboutAgainIsNotLeftOutByTheSessionInLine() {
        SecurityPlaneAgent.QueuedEventRecheck recheck = mock(SecurityPlaneAgent.QueuedEventRecheck.class);
        agent.setQueuedEventRecheck(recheck);
        SecurityEvent again = request("alice", "session-1");
        again.addMetadata("judgedAgainEvent", "first-event");
        ZeroTrustCoverageCounter coverage = new ZeroTrustCoverageCounter(null, "node", null);
        agent.setCoverageCounter(coverage);

        batches.processBatch(List.of(request("alice", "session-1"), again));

        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isEqualTo(2));
        verify(recheck, never()).leftOut(any());
        assertThat(coverage.pending(ZeroTrustCoverageCounter.Kind.SKIPPED)).isZero();
    }

    /** A protected call the stored decisions answer at its turn is a reuse; a sign-in answered so is no protected call. */
    @Test
    @DisplayName("A protected call answered at its turn is counted as a reuse")
    void aProtectedCallAnsweredAtItsTurnIsCountedAsAReuse() {
        SecurityPlaneAgent.QueuedEventRecheck recheck = mock(SecurityPlaneAgent.QueuedEventRecheck.class);
        when(recheck.answeredWithoutAnalysis(any())).thenReturn(true);
        agent.setQueuedEventRecheck(recheck);
        ZeroTrustCoverageCounter coverage = new ZeroTrustCoverageCounter(null, "node", null);
        agent.setCoverageCounter(coverage);

        batches.processBatch(List.of(request("alice", "session-1"), event("bob", "session-2", "AUTHENTICATION")));

        Awaitility.await().untilAsserted(() -> verify(recheck, times(2)).answeredWithoutAnalysis(any()));
        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isZero());
        assertThat(coverage.pending(ZeroTrustCoverageCounter.Kind.REUSED)).isEqualTo(1);
        assertThat(analysed).isEmpty();
    }

    /** An analysis that failed for good, with no decision row written, is a skip of the call it was for. */
    @Test
    @DisplayName("An analysis that failed for good is counted as a skip")
    void anAnalysisThatFailedForGoodIsCountedAsASkip() {
        properties.getAgent().setMaxDeferredRetries(0);
        when(processor.process(any(SecurityEvent.class))).thenThrow(new IllegalStateException("the model is down"));
        ZeroTrustCoverageCounter coverage = new ZeroTrustCoverageCounter(null, "node", null);
        agent.setCoverageCounter(coverage);

        batches.processBatch(List.of(request("alice", "session-1")));

        Awaitility.await().untilAsserted(() ->
                assertThat(coverage.pendingSkipped(ZeroTrustCoverageCounter.DEFER_EXHAUSTED)).isEqualTo(1));
    }

    /** A sign-in is no protected call: past the share or behind its session it counts nothing for the coverage. */
    @Test
    @DisplayName("An event of no protected call counts nothing for the coverage")
    void anEventOfNoProtectedCallCountsNothingForTheCoverage() {
        ZeroTrustCoverageCounter coverage = new ZeroTrustCoverageCounter(null, "node", null);
        agent.setCoverageCounter(coverage);
        batches.processBatch(List.of(request("alice", "session-1")));
        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(1));

        SecurityEvent signIn = event("alice", "session-1", "AUTHENTICATION");
        batches.processBatch(List.of(signIn));

        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isEqualTo(2));
        assertThat(coverage.pending(ZeroTrustCoverageCounter.Kind.SKIPPED)).isZero();
        assertThat(coverage.pending(ZeroTrustCoverageCounter.Kind.REUSED)).isZero();
    }

    // ----- what comes first -----

    @Test
    @DisplayName("A session without a decision is first in line until the model decides one")
    void aSessionWithoutADecisionIsFirstInLineUntilTheModelDecidesOne() {
        release.countDown();
        SecurityEvent first = request("alice", "session-1");
        batches.processBatch(List.of(first));
        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isZero());
        assertThat(first.getMetadata()).containsEntry(AnalysisTurn.FIRST_DECISION, true);

        SecurityEvent next = request("alice", "session-1");
        batches.processBatch(List.of(next));
        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isZero());

        assertThat(next.getMetadata()).containsEntry(AnalysisTurn.FIRST_DECISION, false);
    }

    @Test
    @DisplayName("A failed analysis leaves the session first in line")
    void aFailedAnalysisLeavesTheSessionFirstInLine() {
        release.countDown();
        modelDecides.set(false);
        batches.processBatch(List.of(request("alice", "session-1")));
        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(1));
        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isZero());

        SecurityEvent next = request("alice", "session-1");
        batches.processBatch(List.of(next));
        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(2));
        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isZero());

        assertThat(next.getMetadata()).containsEntry(AnalysisTurn.FIRST_DECISION, true);
    }

    @Test
    @DisplayName("Another session of the user has its own first decision")
    void anotherSessionOfTheUserHasItsOwnFirstDecision() {
        release.countDown();
        batches.processBatch(List.of(request("alice", "session-1")));
        Awaitility.await().untilAsserted(() -> assertThat(analysed).hasSize(1));
        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isZero());

        SecurityEvent otherSession = request("alice", "session-2");
        batches.processBatch(List.of(otherSession));
        Awaitility.await().untilAsserted(() -> assertThat(agent.analysesInProgress()).isZero());

        assertThat(otherSession.getMetadata()).containsEntry(AnalysisTurn.FIRST_DECISION, true);
    }

    // ----- how the engine tells it is behind -----

    @Test
    @DisplayName("It is behind once the analyses reach the configured threshold")
    void itIsBehindOnceTheAnalysesReachTheConfiguredThreshold() {
        properties.getLlmExecutor().setBackpressureQueueThreshold(3);
        assertThat(agent.isBehind()).isFalse();

        batches.processBatch(List.of(request("a", "s"), request("b", "s")));
        assertThat(agent.isBehind()).isFalse();

        batches.processBatch(List.of(request("c", "s")));
        assertThat(agent.isBehind()).isTrue();
    }

    @Test
    @DisplayName("It is not behind when backpressure is off")
    void itIsNotBehindWhenBackpressureIsOff() {
        properties.getLlmExecutor().setBackpressureQueueThreshold(1);
        properties.getLlmExecutor().setBackpressureEnabled(false);

        batches.processBatch(List.of(request("a", "s")));

        assertThat(agent.isBehind()).isFalse();
    }

    @Test
    @DisplayName("A synchronous analysis counts too")
    void aSynchronousAnalysisCountsToo() {
        properties.getLlmExecutor().setBackpressureQueueThreshold(1);

        agent.processSecurityEventOffThread(request("a", "s"));

        assertThat(agent.isBehind()).isTrue();
    }

    @Test
    @DisplayName("No room in the analysis leaves nothing counted")
    void noRoomInTheAnalysisLeavesNothingCounted() {
        SecurityPlaneAgent full = new SecurityPlaneAgent(monitor, new InMemorySecurityContextDataStore(),
                mock(CentralAuditFacade.class), processor, properties, task -> {
                    throw new RejectedExecutionException("full");
                });

        CompletableFuture<SecurityEventContext> decided = full.processSecurityEventOffThread(request("a", "s"));

        assertThat(decided).isCompletedExceptionally();
        assertThat(full.analysesInProgress()).isZero();
        verify(processor, never()).process(any());
    }
}
