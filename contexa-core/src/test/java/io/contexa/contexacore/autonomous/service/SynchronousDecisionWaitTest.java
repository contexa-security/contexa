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
import io.contexa.contexacommon.store.ContexaStores;
import io.contexa.contexacommon.store.StoreUnavailableException;
import io.contexa.contexacore.SecurityEventContext;
import io.contexa.contexacore.autonomous.SecurityPlaneAgent;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustEventCategory;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustSpringEvent;
import io.contexa.contexacore.autonomous.event.listener.ZeroTrustEventListener;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.autonomous.execution.ZeroTrustAccessDeniedException;
import io.contexa.contexacore.autonomous.processor.ProcessingResult;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustCoverageCounter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.dao.QueryTimeoutException;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A synchronous decision holds the application's request thread for a bounded wait. The analysis goes on after
 * it, on the analysis threads, and its verdict is stored for the next request. A request whose verdict did not come in
 * time is not let through, and what it answers is not stored: only this request is refused.
 */
class SynchronousDecisionWaitTest {

    private static final String USER = "alice";
    private static final String CONTEXT = "context-a";
    private static final Duration WAIT = Duration.ofMillis(150);
    /** Far longer than a store that is down may hold a request. */
    private static final Duration LONG_WAIT = Duration.ofSeconds(5);
    private static final Duration WHILE_DOWN = Duration.ofMillis(200);

    private final ZeroTrustEventListener listener = mock(ZeroTrustEventListener.class);
    private final SecurityPlaneAgent agent = mock(SecurityPlaneAgent.class);
    private final ZeroTrustActionRepository repository = mock(ZeroTrustActionRepository.class);
    private SynchronousProtectableDecisionService service;
    private ContexaStores stores;

    @AfterEach
    void tearDown() {
        if (stores != null) {
            stores.destroy();
        }
    }

    /** The analysis reads the store on the application's client, so a store that is down holds it for long. */
    private void aStoreIsDown() {
        stores = new ContexaStores();
        stores.redis().watchWith(() -> {
            throw new IllegalStateException("still down");
        });
        stores.redis().fail(new QueryTimeoutException("no answer"));
        service.setContexaStores(stores);
        service.setDecisionWait(LONG_WAIT);
        service.setStoreDownWait(WHILE_DOWN);
    }

    private long millisSince(long began) {
        return (System.nanoTime() - began) / 1_000_000;
    }

    @BeforeEach
    void setUp() {
        service = new SynchronousProtectableDecisionService(mock(ZeroTrustEventPublisher.class), listener, agent,
                repository);
        service.setDecisionWait(WAIT);
        when(listener.generateAuthorizationContextBindingHash(any())).thenReturn(CONTEXT);
        when(listener.shouldPublishSynchronousAuthorizationEvent(any())).thenReturn(true);
        when(repository.getCurrentAction(USER, CONTEXT)).thenReturn(ZeroTrustAction.PENDING_ANALYSIS);
    }

    private static ZeroTrustSpringEvent person() {
        return event(Map.of("protectableSync", true));
    }

    private static ZeroTrustSpringEvent agentRequest() {
        return event(Map.of("protectableSync", true, "executionSubjectKind", "AUTONOMOUS_AGENT"));
    }

    private static ZeroTrustSpringEvent event(Map<String, Object> payload) {
        return ZeroTrustSpringEvent.builder(new Object()).category(ZeroTrustEventCategory.AUTHORIZATION)
                .eventType(ZeroTrustSpringEvent.TYPE_AUTHORIZATION_METHOD).userId(USER).sessionId("session-1")
                .clientIp("10.0.0.1").userAgent("agent").resource("/records/1").payload(payload).build();
    }

    private static SecurityEventContext decided(String action, boolean byAModel) {
        SecurityEventContext context = decided(action);
        ((ProcessingResult) context.getMetadata().get("processingResult")).setLlmDecisionPresent(byAModel);
        return context;
    }

    private static SecurityEventContext decided(String action) {
        SecurityEventContext context = SecurityEventContext.builder()
                .securityEvent(SecurityEvent.builder().eventId("event-1").userId(USER).build()).build();
        context.addMetadata("processingResult", ProcessingResult.builder().success(true).action(action).build());
        return context;
    }

    @Test
    @DisplayName("A verdict in time is the answer")
    void aVerdictInTimeIsTheAnswer() {
        when(agent.processSecurityEventOffThread(any()))
                .thenReturn(CompletableFuture.completedFuture(decided("ALLOW")));

        assertThat(service.analyze(person()).action()).isEqualTo(ZeroTrustAction.ALLOW);

        verify(agent, never()).processSecurityEvent(any());
    }

    @Test
    @DisplayName("The request thread is held for the wait and no longer")
    void theRequestThreadIsHeldForTheWaitAndNoLonger() {
        when(agent.processSecurityEventOffThread(any())).thenReturn(new CompletableFuture<>());

        long began = System.nanoTime();
        SynchronousProtectableDecisionService.SyncDecisionResult result = service.analyze(person());
        long waitedMs = (System.nanoTime() - began) / 1_000_000;

        assertThat(result.action()).as("no step-up settles that nobody answered").isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
        assertThat(waitedMs).isBetween(WAIT.toMillis() - 20, WAIT.toMillis() + 2_000);
        assertThat(result.processingContext()).as("no analysis is reported as finished").isNull();
    }

    @Test
    @DisplayName("What the request answers is not stored")
    void whatTheRequestAnswersIsNotStored() {
        when(agent.processSecurityEventOffThread(any())).thenReturn(new CompletableFuture<>());

        service.analyze(person());

        verify(repository, never()).saveAction(any(), any(), any());
        verify(repository, never()).writeFinalAction(any(), any(), any());
    }

    @Test
    @DisplayName("An allow of an earlier request does not let it through")
    void anAllowOfAnEarlierRequestDoesNotLetItThrough() {
        when(agent.processSecurityEventOffThread(any())).thenReturn(new CompletableFuture<>());
        when(repository.getCurrentAction(USER, CONTEXT)).thenReturn(ZeroTrustAction.ALLOW);

        assertThat(service.analyze(person()).action()).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
    }

    @Test
    @DisplayName("A CHALLENGE that is in force stays the answer")
    void aChallengeThatIsInForceStaysTheAnswer() {
        when(agent.processSecurityEventOffThread(any())).thenReturn(new CompletableFuture<>());
        when(repository.getCurrentAction(USER, CONTEXT)).thenReturn(ZeroTrustAction.CHALLENGE);

        assertThat(service.analyze(person()).action()).isEqualTo(ZeroTrustAction.CHALLENGE);
    }

    @Test
    @DisplayName("A CHALLENGE no model decided leaves the request undecided, one a model decided asks for the step-up")
    void aChallengeNoModelDecidedLeavesTheRequestUndecided() {
        when(agent.processSecurityEventOffThread(any())).thenReturn(CompletableFuture.completedFuture(decided("CHALLENGE", false)));
        assertThat(service.analyze(person()).action()).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);

        when(agent.processSecurityEventOffThread(any())).thenReturn(CompletableFuture.completedFuture(decided("CHALLENGE", true)));
        assertThat(service.analyze(person()).action()).isEqualTo(ZeroTrustAction.CHALLENGE);
    }

    @Test
    @DisplayName("Without a model, the BLOCK the application chose for it and a restriction in force still answer")
    void withoutAModelAChosenBlockAndARestrictionInForceStillAnswer() {
        when(agent.processSecurityEventOffThread(any())).thenReturn(CompletableFuture.completedFuture(decided("BLOCK", false)));
        assertThat(service.analyze(person()).action()).isEqualTo(ZeroTrustAction.BLOCK);

        when(agent.processSecurityEventOffThread(any())).thenReturn(CompletableFuture.completedFuture(decided("CHALLENGE", false)));
        when(repository.getCurrentAction(USER, CONTEXT)).thenReturn(ZeroTrustAction.BLOCK);
        assertThat(service.analyze(person()).action()).isEqualTo(ZeroTrustAction.BLOCK);
    }

    @Test
    @DisplayName("An agent's CHALLENGE no model decided still asks its accountable person")
    void anAgentsChallengeNoModelDecidedStillAsksItsAccountablePerson() {
        when(agent.processSecurityEventOffThread(any())).thenReturn(CompletableFuture.completedFuture(decided("CHALLENGE", false)));

        assertThat(service.analyze(agentRequest()).action()).isEqualTo(ZeroTrustAction.CHALLENGE);
    }

    @Test
    @DisplayName("A stricter decision that landed meanwhile is the answer")
    void aStricterDecisionThatLandedMeanwhileIsTheAnswer() {
        when(agent.processSecurityEventOffThread(any())).thenReturn(new CompletableFuture<>());
        when(repository.getCurrentAction(USER, CONTEXT)).thenReturn(ZeroTrustAction.BLOCK);

        assertThat(service.analyze(person()).action()).isEqualTo(ZeroTrustAction.BLOCK);
    }

    @Test
    @DisplayName("A store that is down ends the wait and the person is an outage")
    void aStoreThatIsDownEndsTheWaitAndThePersonIsAnOutage() {
        aStoreIsDown();
        when(agent.processSecurityEventOffThread(any())).thenReturn(new CompletableFuture<>());

        long began = System.nanoTime();
        assertThatThrownBy(() -> service.analyze(person())).isInstanceOf(StoreUnavailableException.class);

        assertThat(millisSince(began)).isLessThan(LONG_WAIT.toMillis() / 2);
    }

    @Test
    @DisplayName("A store that is down ends the wait and the agent is busy")
    void aStoreThatIsDownEndsTheWaitAndTheAgentIsBusy() {
        aStoreIsDown();
        when(agent.processSecurityEventOffThread(any())).thenReturn(new CompletableFuture<>());

        long began = System.nanoTime();
        assertThatThrownBy(() -> service.analyze(agentRequest())).isInstanceOf(ZeroTrustAccessDeniedException.class);

        assertThat(millisSince(began)).isLessThan(LONG_WAIT.toMillis() / 2);
    }

    @Test
    @DisplayName("A restriction in force stands while a store is down")
    void aRestrictionInForceStandsWhileAStoreIsDown() {
        aStoreIsDown();
        when(agent.processSecurityEventOffThread(any())).thenReturn(new CompletableFuture<>());

        when(repository.getCurrentAction(USER, CONTEXT)).thenReturn(ZeroTrustAction.BLOCK);
        assertThat(service.analyze(person()).action()).isEqualTo(ZeroTrustAction.BLOCK);

        when(repository.getCurrentAction(USER, CONTEXT)).thenReturn(ZeroTrustAction.CHALLENGE);
        assertThat(service.analyze(person()).action()).isEqualTo(ZeroTrustAction.CHALLENGE);
    }

    @Test
    @DisplayName("A verdict that comes in the short wait is still the answer")
    void aVerdictThatComesInTheShortWaitIsStillTheAnswer() {
        aStoreIsDown();
        CompletableFuture<SecurityEventContext> soon = new CompletableFuture<>();
        when(agent.processSecurityEventOffThread(any())).thenReturn(soon);
        CompletableFuture.delayedExecutor(50, TimeUnit.MILLISECONDS)
                .execute(() -> soon.complete(decided("CHALLENGE")));

        assertThat(service.analyze(person()).action()).isEqualTo(ZeroTrustAction.CHALLENGE);
    }

    @Test
    @DisplayName("No room for the analysis answers at once")
    void noRoomForTheAnalysisAnswersAtOnce() {
        when(agent.processSecurityEventOffThread(any()))
                .thenReturn(CompletableFuture.failedFuture(new RejectedExecutionException("full")));
        ZeroTrustCoverageCounter coverage = new ZeroTrustCoverageCounter(null, "node", null);
        service.setCoverageCounter(coverage);

        long began = System.nanoTime();
        assertThat(service.analyze(person()).action()).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);

        assertThat((System.nanoTime() - began) / 1_000_000).isLessThan(WAIT.toMillis());
        // The analysis never ran, so no decision row tells of the request.
        assertThat(coverage.pendingSkipped(ZeroTrustCoverageCounter.SYNC_ANALYSIS_REJECTED)).isEqualTo(1);
    }

    @Test
    @DisplayName("A failure of the analysis stays the failure it was")
    void aFailureOfTheAnalysisStaysTheFailureItWas() {
        when(agent.processSecurityEventOffThread(any()))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("pipeline")));

        assertThatThrownBy(() -> service.analyze(person()))
                .isInstanceOf(IllegalStateException.class).hasMessage("pipeline");
    }

    @Test
    @DisplayName("An agent is told the engine is busy")
    void anAgentIsToldTheEngineIsBusy() {
        when(agent.processSecurityEventOffThread(any())).thenReturn(new CompletableFuture<>());

        assertThatThrownBy(() -> service.analyze(agentRequest()))
                .isInstanceOfSatisfying(ZeroTrustAccessDeniedException.class,
                        denied -> assertThat(denied.getBusyRetryAfterSeconds()).isPositive());
    }

    @Test
    @DisplayName("Without a wait the analysis runs in the request as it did")
    void withoutAWaitTheAnalysisRunsInTheRequestAsItDid() {
        service.setDecisionWait(null);
        when(agent.processSecurityEvent(any())).thenReturn(decided("ALLOW"));

        assertThat(service.analyze(person()).action()).isEqualTo(ZeroTrustAction.ALLOW);

        verify(agent, never()).processSecurityEventOffThread(any());
    }
}
