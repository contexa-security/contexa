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
import io.contexa.contexacore.autonomous.context.collector.DefaultProtectableWorkProfileCollector;
import io.contexa.contexacore.autonomous.context.collector.DefaultSessionNarrativeCollector;
import io.contexa.contexacore.autonomous.context.collector.SessionNarrativeSnapshot;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustEventCategory;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustSpringEvent;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.autonomous.event.support.ZeroTrustSecurityEventConverter;
import io.contexa.contexacore.autonomous.store.InMemorySecurityContextDataStore;
import io.contexa.contexacore.autonomous.store.SessionDecisionRecord;
import io.contexa.contexacore.autonomous.tiered.SecurityDecision;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustCoverageCounter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

/**
 * A request answered by the decision already in force (an ALLOW still valid, a stored restriction, the request sent
 * again after a passed step-up) is not analysed, yet it is part of what its session did. Of those, only the first
 * request sent again after a passed step-up of the ones a filter stopped is learned.
 */
class UnanalysedRequestRecorderTest {

    private static final String SESSION = "session-1";
    private static final String EXPORTS = "/api/projects/GB-500/exports";
    private static final String CUSTOMER = "/api/customers/CUS-0012";
    private static final Authentication ALICE = new UsernamePasswordAuthenticationToken("alice", "n/a", List.of());

    private InMemorySecurityContextDataStore store;
    private ContextObservationRecorder recorder;
    private DefaultSessionNarrativeCollector collector;
    private UnanalysedRequestRecorder unanalysed;

    @BeforeEach
    void setUp() {
        store = new InMemorySecurityContextDataStore();
        recorder = new ContextObservationRecorder(store);
        collector = new DefaultSessionNarrativeCollector(store, recorder);
        unanalysed = new UnanalysedRequestRecorder(collector, recorder, null, null);
    }

    @Test
    @DisplayName("An unanalysed request is learned only as the first one sent again of the requests a step up verified")
    void anUnanalysedRequestIsLearnedOnlyAsTheFirstOneSentAgainOfTheRequestsAStepUpVerified() {
        // A request a filter stopped under a CHALLENGE used to be kept as a fact of its session only, because a
        // stopped request carries no method facts. Sent again after the user passed the step-up, it reaches the
        // protected method with them and is the verified user's request, so the first one sent again is learned as the
        // challenged request is. Any other request answered by the decision in force is still not learned, and what is
        // staged for it later is never committed.
        SecurityLearningService learning = mock(SecurityLearningService.class);
        VerificationLearningService verification = verification(learning);
        UnanalysedRequestRecorder learningRecorder = learningRecorder(verification);
        learningRecorder.recordRequest(ALICE, ZeroTrustAction.CHALLENGE);
        verification.learnStepUp("alice", "request-challenged");

        ZeroTrustSpringEvent resent = event("request-resent", "2026-09-30T03:19:00Z", 20);
        learningRecorder.record(read("request-read", "2026-09-30T03:18:55Z"), ZeroTrustAction.ALLOW);
        learningRecorder.record(resent, ZeroTrustAction.ALLOW);
        learningRecorder.record(event("request-again", "2026-09-30T03:19:05Z", 20), ZeroTrustAction.ALLOW);

        ArgumentCaptor<SecurityEvent> learned = ArgumentCaptor.forClass(SecurityEvent.class);
        verify(learning).learnVerifiedResend(eq("alice"), any(SecurityDecision.class), learned.capture());
        verifyNoMoreInteractions(learning);
        assertThat(learned.getValue().getMetadata())
                .containsEntry("requestId", "request-resent")
                .containsEntry("requestItems", 20)
                .containsEntry("verifiedBy", "STEP_UP")
                .containsEntry("verificationWeight", 0.5);
        // The work profile learns it with its item count at the reduced weight, as the challenged request.
        assertThat(store.getRecentWorkProfileObservations(null, "alice", 10)).singleElement().satisfies(line -> {
            String[] fields = line.split("\\|", -1);
            assertThat(new String(Base64.getUrlDecoder().decode(fields[21]), StandardCharsets.UTF_8)).isEqualTo("20");
            assertThat(fields[22]).isEqualTo("0.5");
        });

        SecurityEvent request = ZeroTrustSecurityEventConverter.convert(resent);
        List<Boolean> staged = new ArrayList<>();
        recorder.stage(request, ContextObservationRecorder.WORK_PROFILE, null,
                commit -> staged.add(commit.learnable()));
        recorder.commit(request, ZeroTrustAction.ALLOW.name(), true);

        assertThat(recorder.committed(request)).isTrue();
        assertThat(staged).isEmpty();
    }

    @Test
    @DisplayName("A request stopped under a block or sent again before the step up is not learned")
    void aRequestStoppedUnderABlockOrSentAgainBeforeTheStepUpIsNotLearned() {
        // Only the step-up a CHALLENGE asks for verifies the request a filter stopped, and only once passed.
        SecurityLearningService learning = mock(SecurityLearningService.class);
        VerificationLearningService verification = verification(learning);
        UnanalysedRequestRecorder learningRecorder = learningRecorder(verification);

        learningRecorder.recordRequest(ALICE, ZeroTrustAction.BLOCK);
        verification.learnStepUp("alice", "request-blocked");
        learningRecorder.record(event("request-after-block", "2026-09-30T03:19:00Z", 20), ZeroTrustAction.ALLOW);
        learningRecorder.recordRequest(ALICE, ZeroTrustAction.CHALLENGE);
        learningRecorder.record(event("request-before-step-up", "2026-09-30T03:20:00Z", 20), ZeroTrustAction.ALLOW);

        verify(learning, never()).learnVerifiedResend(any(), any(), any());
        assertThat(store.getRecentWorkProfileObservations(null, "alice", 10)).isEmpty();
    }

    @Test
    @DisplayName("A request a filter stopped is counted by the action in force, and one without a user is not")
    void aRequestAFilterStoppedIsCountedByTheActionInForce() {
        ZeroTrustCoverageCounter counter = mock(ZeroTrustCoverageCounter.class);
        unanalysed.setCoverageCounter(counter);

        unanalysed.recordRequest(ALICE, ZeroTrustAction.BLOCK);
        unanalysed.recordRequest(null, ZeroTrustAction.BLOCK);

        verify(counter).stoppedInForce(ZeroTrustAction.BLOCK);
        verifyNoMoreInteractions(counter);
    }

    @Test
    @DisplayName("An allowed request that was not analysed is recorded in its session once")
    void anAllowedRequestThatWasNotAnalysedIsRecordedInItsSessionOnce() {
        ZeroTrustSpringEvent event = event("request-1", "2026-09-30T03:17:00Z", 300);

        unanalysed.record(event, ZeroTrustAction.ALLOW);
        unanalysed.record(event, ZeroTrustAction.ALLOW);

        assertThat(store.getRecentSessionDecisions(SESSION, 10)).singleElement().satisfies(line -> {
            SessionDecisionRecord decision = SessionDecisionRecord.decode(line);
            assertThat(decision.outcome()).isEqualTo("ALLOW");
            assertThat(decision.path()).isEqualTo(EXPORTS);
            assertThat(decision.items()).isEqualTo(300);
        });
        assertThat(store.getRecentSessionProtectableAccesses(SESSION, 10)).containsExactly(EXPORTS);
        assertThat(store.getSessionLastRequestTime(SESSION))
                .isEqualTo(Instant.parse("2026-09-30T03:17:00Z").toEpochMilli());
    }

    /** An agent's request the ALLOW in force answers is recorded before its method runs, as a synchronous one is. */
    @Test
    @DisplayName("A request the ALLOW in force let run and the application refused is recorded as refused only")
    void aRequestTheAllowInForceLetRunAndTheApplicationRefusedIsRecordedAsRefusedOnly() {
        ZeroTrustSpringEvent event = event("request-1", "2026-09-30T03:17:00Z", 300,
                Map.of("methodExecutionOutcome", "NOT_RUN"));
        SecurityEvent refused = ZeroTrustSecurityEventConverter.convert(event);

        unanalysed.record(event, ZeroTrustAction.ALLOW);
        recorder.reopenRefused(refused);
        recorder.commit(refused, SessionDecisionRecord.AUTHORIZATION_DENIED, true);
        // Recorded off the request's thread, the ALLOW may come after the refusal and then changes nothing.
        unanalysed.record(event, ZeroTrustAction.ALLOW);

        assertThat(store.getRecentSessionDecisions(SESSION, 10)).singleElement().satisfies(line ->
                assertThat(SessionDecisionRecord.decode(line).outcome())
                        .isEqualTo(SessionDecisionRecord.AUTHORIZATION_DENIED));
    }

    /** A request that passed before its verdict is a fact of its session, once, and is not learned. */
    @Test
    @DisplayName("A request that passed before its verdict is recorded in its session once and is not learned")
    void aRequestThatPassedBeforeItsVerdictIsRecordedInItsSessionOnceAndIsNotLearned() {
        SecurityLearningService learning = mock(SecurityLearningService.class);
        UnanalysedRequestRecorder learningRecorder = learningRecorder(verification(learning));
        ZeroTrustSpringEvent event = event("request-passed", "2026-09-30T03:17:00Z", 0);

        learningRecorder.recordPassed(event);
        learningRecorder.recordPassed(event);

        assertThat(store.getRecentSessionDecisions(SESSION, 10)).singleElement().satisfies(line ->
                assertThat(SessionDecisionRecord.decode(line).outcome()).isEqualTo("ALLOW"));
        assertThat(store.getRecentWorkProfileObservations(null, "alice", 10)).isEmpty();
        verify(learning, never()).learnVerifiedResend(any(), any(), any());
    }

    /** Nothing resolves a request no analysis reaches again, so only its mark stays, not its session's history. */
    @Test
    @DisplayName("A request no analysis reaches keeps only its mark")
    void aRequestNoAnalysisReachesKeepsOnlyItsMark() {
        ZeroTrustSpringEvent answered = event("request-1", "2026-09-30T03:17:00Z", 300);
        ZeroTrustSpringEvent passed = event("request-2", "2026-09-30T03:18:00Z", 0);

        unanalysed.record(answered, ZeroTrustAction.ALLOW);
        unanalysed.recordPassed(passed);

        for (ZeroTrustSpringEvent event : List.of(answered, passed)) {
            SecurityEvent request = ZeroTrustSecurityEventConverter.convert(event);
            assertThat(recorder.committed(request)).isTrue();
            assertThat(recorder.staged(request)).isFalse();
        }
        assertThat(store.getRecentSessionDecisions(SESSION, 10)).hasSize(2);
        assertThat(store.getRecentSessionProtectableAccesses(SESSION, 10)).containsExactly(EXPORTS, EXPORTS);
    }

    /** An analysis of the same request still running reads on what it staged. */
    @Test
    @DisplayName("A request being analysed keeps its snapshot when the decision in force answers it meanwhile")
    void aRequestBeingAnalysedKeepsItsSnapshotWhenTheDecisionInForceAnswersItMeanwhile() {
        ZeroTrustSpringEvent event = event("request-1", "2026-09-30T03:17:00Z", 300);
        SecurityEvent analysed = ZeroTrustSecurityEventConverter.convert(event);
        SessionNarrativeSnapshot snapshot = collector.collect(analysed).orElseThrow();

        unanalysed.record(event, ZeroTrustAction.ALLOW);

        assertThat(collector.collect(analysed)).containsSame(snapshot);
        assertThat(store.getRecentSessionDecisions(SESSION, 10)).hasSize(1);
    }

    @Test
    @DisplayName("A restricted request is recorded under the restriction in force")
    void aRestrictedRequestIsRecordedUnderTheRestrictionInForce() {
        unanalysed.record(event("request-1", "2026-09-30T03:17:00Z", 300), ZeroTrustAction.ALLOW);
        unanalysed.record(event("request-2", "2026-09-30T03:18:00Z", 200), ZeroTrustAction.CHALLENGE);

        assertThat(store.getRecentSessionDecisions(SESSION, 10))
                .extracting(line -> SessionDecisionRecord.decode(line).outcome())
                .containsExactly("ALLOW", "CHALLENGE");
        assertThat(store.getRecentSessionProtectableAccesses(SESSION, 10)).containsExactly(EXPORTS, EXPORTS);
    }

    /**
     * The person let this one request through; the challenge in force stands for the agent's next ones. An asynchronous
     * request is recorded after it ran, under that challenge; a synchronous one as allowed, before it runs.
     */
    @Test
    @DisplayName("A request its accountable person confirmed is recorded as confirmed and run")
    void aConfirmedRequestIsRecordedAsConfirmedAndRun() {
        String confirmed = AgentConfirmationFacts.ID;
        unanalysed.record(event("request-1", "2026-09-30T03:17:00Z", 480, Map.of(confirmed, "confirmation-1",
                "methodExecutionOutcome", "COMPLETED")), ZeroTrustAction.CHALLENGE);
        unanalysed.record(event("request-2", "2026-09-30T03:18:00Z", 480, Map.of(confirmed, "confirmation-2",
                "methodExecutionOutcome", "NOT_RUN")), ZeroTrustAction.ALLOW);
        unanalysed.record(event("request-3", "2026-09-30T03:19:00Z", 480, Map.of(confirmed, "confirmation-3",
                "methodExecutionOutcome", "NOT_RUN")), ZeroTrustAction.CHALLENGE);
        unanalysed.record(event("request-4", "2026-09-30T03:20:00Z", 480), ZeroTrustAction.CHALLENGE);
        unanalysed.record(event("request-5", "2026-09-30T03:21:00Z", 480), ZeroTrustAction.ALLOW);

        assertThat(store.getRecentSessionDecisions(SESSION, 10)).extracting(SessionDecisionRecord::decode)
                .extracting(SessionDecisionRecord::outcome, SessionDecisionRecord::confirmedAndRun,
                        SessionDecisionRecord::stoppedBeforeItRan)
                .containsExactly(tuple("CHALLENGE", true, false), tuple("ALLOW", true, false),
                        tuple("CHALLENGE", false, true), tuple("CHALLENGE", false, false), tuple("ALLOW", false, false));
    }

    @Test
    @DisplayName("No decision in force records nothing since the request is analysed")
    void noDecisionInForceRecordsNothingSinceTheRequestIsAnalysed() {
        unanalysed.record(event("request-1", "2026-09-30T03:17:00Z", 300), ZeroTrustAction.PENDING_ANALYSIS);
        unanalysed.record(event("request-2", "2026-09-30T03:18:00Z", 300), null);
        unanalysed.record(null, ZeroTrustAction.ALLOW);

        assertThat(store.getRecentSessionDecisions(SESSION, 10)).isEmpty();
        assertThat(store.getRecentSessionProtectableAccesses(SESSION, 10)).isEmpty();
        assertThat(store.getSessionLastRequestTime(SESSION)).isNull();
    }

    @Test
    @DisplayName("A request its analysis already recorded is not recorded again")
    void aRequestItsAnalysisAlreadyRecordedIsNotRecordedAgain() {
        ZeroTrustSpringEvent event = event("request-1", "2026-09-30T03:17:00Z", 300);
        recorder.commit(ZeroTrustSecurityEventConverter.convert(event), "BLOCK", true);

        unanalysed.record(event, ZeroTrustAction.ALLOW);

        assertThat(store.getRecentSessionDecisions(SESSION, 10)).singleElement()
                .satisfies(line -> assertThat(SessionDecisionRecord.decode(line).outcome()).isEqualTo("BLOCK"));
    }

    @Test
    @DisplayName("The next analysed request sees what the session already exported under the decision in force")
    void theNextAnalysedRequestSeesWhatTheSessionAlreadyExportedUnderTheDecisionInForce() {
        unanalysed.record(event("request-1", "2026-09-30T03:17:00Z", 300), ZeroTrustAction.ALLOW);

        SecurityEvent next = ZeroTrustSecurityEventConverter.convert(event("request-2", "2026-09-30T03:17:20Z", 200));
        SessionNarrativeSnapshot snapshot = collector.collect(next).orElseThrow();

        List<SessionDecisionRecord> decisions = snapshot.getSessionDecisions();
        assertThat(decisions).singleElement().satisfies(decision -> {
            assertThat(decision.outcome()).isEqualTo("ALLOW");
            assertThat(decision.items()).isEqualTo(300);
            assertThat(decision.target()).isNotNull();
        });
        assertThat(snapshot.getSessionProtectableSequence()).containsExactly(EXPORTS, EXPORTS);
        assertThat(snapshot.getLastRequestIntervalMs()).isEqualTo(20_000L);
    }

    @Test
    @DisplayName("A request a web filter stopped is recorded under the action in force")
    void aRequestAWebFilterStoppedIsRecordedUnderTheActionInForce() {
        ZeroTrustEventPublisher publisher = mock(ZeroTrustEventPublisher.class);
        Authentication authentication = new UsernamePasswordAuthenticationToken("alice", "n/a", List.of());
        Map<String, Object> payload = new HashMap<>();
        payload.put("requestId", "request-9");
        payload.put("httpMethod", "GET");
        payload.put("requestPath", "/api/customers/CUS-0012");
        payload.put("granted", false);
        payload.put("authorizationCheck", "URL_POLICY");
        payload.put("methodExecutionOutcome", ZeroTrustEventPublisher.METHOD_NOT_RUN);
        ZeroTrustSpringEvent stopped = ZeroTrustSpringEvent.builder(UnanalysedRequestRecorderTest.class)
                .category(ZeroTrustEventCategory.AUTHORIZATION)
                .eventType(ZeroTrustSpringEvent.TYPE_AUTHORIZATION_METHOD)
                .userId("alice")
                .sessionId(SESSION)
                .resource("/api/customers/CUS-0012")
                .eventTimestamp(Instant.parse("2026-09-30T03:18:00Z"))
                .payload(payload)
                .build();
        when(publisher.buildRequestAuthorizationEvent(authentication, false, "CHALLENGE")).thenReturn(stopped);
        UnanalysedRequestRecorder withPublisher = new UnanalysedRequestRecorder(collector, recorder, null, publisher);

        withPublisher.recordRequest(authentication, ZeroTrustAction.CHALLENGE);
        withPublisher.recordRequest(authentication, ZeroTrustAction.PENDING_ANALYSIS);
        withPublisher.recordRequest(null, ZeroTrustAction.CHALLENGE);

        assertThat(store.getRecentSessionDecisions(SESSION, 10)).singleElement().satisfies(line -> {
            SessionDecisionRecord decision = SessionDecisionRecord.decode(line);
            assertThat(decision.outcome()).isEqualTo("CHALLENGE");
            assertThat(decision.path()).isEqualTo("/api/customers/CUS-0012");
            assertThat(decision.heldInForce()).as("held by the challenge, not decided").isTrue();
        });
        assertThat(store.getSessionLastRequestTime(SESSION))
                .isEqualTo(Instant.parse("2026-09-30T03:18:00Z").toEpochMilli());
    }

    private VerificationLearningService verification(SecurityLearningService learning) {
        return new VerificationLearningService(store, learning, new DefaultProtectableWorkProfileCollector(store),
                null);
    }

    /** A recorder whose web filter stops the user's export under the action in force, before the step-up. */
    private UnanalysedRequestRecorder learningRecorder(VerificationLearningService verification) {
        ZeroTrustEventPublisher publisher = mock(ZeroTrustEventPublisher.class);
        when(publisher.buildRequestAuthorizationEvent(eq(ALICE), eq(false), anyString())).thenReturn(stoppedExport());
        UnanalysedRequestRecorder stopping = new UnanalysedRequestRecorder(collector, recorder, null, publisher);
        stopping.setVerificationLearningService(verification);
        return stopping;
    }

    /** The export as the filter stopped it: its method and URI, no method facts, in the session before the step-up. */
    private static ZeroTrustSpringEvent stoppedExport() {
        Map<String, Object> payload = new HashMap<>();
        payload.put("requestId", "request-stopped");
        payload.put("httpMethod", "POST");
        payload.put("requestUri", EXPORTS);
        payload.put("requestPath", EXPORTS);
        payload.put("granted", false);
        payload.put("authorizationCheck", "URL_POLICY");
        return ZeroTrustSpringEvent.builder(UnanalysedRequestRecorderTest.class)
                .category(ZeroTrustEventCategory.AUTHORIZATION)
                .eventType(ZeroTrustSpringEvent.TYPE_AUTHORIZATION_METHOD)
                .userId("alice")
                .sessionId("session-0")
                .resource(EXPORTS)
                .eventTimestamp(Instant.parse("2026-09-30T03:18:00Z"))
                .payload(payload)
                .build();
    }

    /** Another protected request of the session, a customer read, answered by the decision in force. */
    private static ZeroTrustSpringEvent read(String requestId, String at) {
        Map<String, Object> payload = new HashMap<>();
        payload.put("requestId", requestId);
        payload.put("httpMethod", "GET");
        payload.put("requestPath", CUSTOMER);
        payload.put("protectableResourceId", "ops.Customers#customer");
        payload.put("granted", true);
        payload.put("className", "ops.Customers");
        payload.put("methodName", "customer");
        return ZeroTrustSpringEvent.builder(UnanalysedRequestRecorderTest.class)
                .category(ZeroTrustEventCategory.AUTHORIZATION)
                .eventType(ZeroTrustSpringEvent.TYPE_AUTHORIZATION_METHOD)
                .userId("alice")
                .sessionId(SESSION)
                .resource(CUSTOMER)
                .eventTimestamp(Instant.parse(at))
                .payload(payload)
                .build();
    }

    private static ZeroTrustSpringEvent event(String requestId, String at, int items) {
        return event(requestId, at, items, Map.of());
    }

    private static ZeroTrustSpringEvent event(String requestId, String at, int items, Map<String, Object> facts) {
        Map<String, Object> payload = new HashMap<>(facts);
        payload.put("requestId", requestId);
        payload.put("httpMethod", "POST");
        payload.put("requestPath", EXPORTS);
        payload.put("protectableResourceUrl", "/api/projects/{projectId}/exports");
        payload.put("protectableResourceId", "ops.Documents#exportDocuments");
        payload.put("protectableDeclared", true);
        payload.put("granted", true);
        payload.put("className", "ops.Documents");
        payload.put("methodName", "exportDocuments");
        payload.put("requestItems", items);
        return ZeroTrustSpringEvent.builder(UnanalysedRequestRecorderTest.class)
                .category(ZeroTrustEventCategory.AUTHORIZATION)
                .eventType(ZeroTrustSpringEvent.TYPE_AUTHORIZATION_METHOD)
                .userId("alice")
                .sessionId(SESSION)
                .clientIp("203.0.113.10")
                .userAgent("JUnit")
                .resource(EXPORTS)
                .eventTimestamp(Instant.parse(at))
                .payload(payload)
                .build();
    }
}
