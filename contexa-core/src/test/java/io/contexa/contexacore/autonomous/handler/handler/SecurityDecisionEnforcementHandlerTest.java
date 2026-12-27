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

import io.contexa.contexacore.autonomous.blocking.BlockingSignalBroadcaster;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.SecurityEventContext;
import io.contexa.contexacore.autonomous.SecurityPlaneAgent;
import io.contexa.contexacore.autonomous.context.collector.ContextObservationRecorder;
import io.contexa.contexacore.autonomous.context.collector.DefaultProtectableWorkProfileCollector;
import io.contexa.contexacore.autonomous.store.InMemorySecurityContextDataStore;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.processor.ProcessingResult;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.service.DeletedAccountWriteFence;
import io.contexa.contexacore.autonomous.service.LearningPromotionService;
import io.contexa.contexacore.autonomous.service.VerificationLearningService;
import io.contexa.contexacore.autonomous.service.IBlockedUserRecorder;
import io.contexa.contexacore.autonomous.service.SecurityLearningService;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexacore.monitoring.ai.AiSecurityDecisionObservationWriter;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.audit.AgentDecisionRecord;
import io.contexa.contexacore.autonomous.agent.AgentContainmentService;
import io.contexa.contexacore.autonomous.agent.AgentScopeService;
import io.contexa.contexacore.autonomous.signal.RiskSignal;
import io.contexa.contexacore.autonomous.signal.RiskSignalEmitter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.time.Duration;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SecurityDecisionEnforcementHandlerTest {

    @Mock
    private ZeroTrustActionRepository actionRepository;

    @Mock
    private SecurityLearningService securityLearningService;

    @Mock
    IBlockedUserRecorder blockedUserRecorder;

    @Mock
    private BlockingSignalBroadcaster blockingSignalBroadcaster;
    @Mock
    private AiSecurityDecisionObservationWriter aiSecurityDecisionObservationWriter;
    private SecurityDecisionEnforcementHandler handler;

    @BeforeEach
    void setUp() {
        when(aiSecurityDecisionObservationWriter.recordDecision(any(), any(), any())).thenReturn("observation-1");
        when(aiSecurityDecisionObservationWriter.isStoreConfigured()).thenReturn(true);
        when(actionRepository.saveFinalAction(anyString(), any(ZeroTrustAction.class), anyMap())).thenReturn(true);
        when(actionRepository.writeFinalAction(anyString(), any(ZeroTrustAction.class), anyMap()))
                .thenReturn(ZeroTrustActionRepository.FinalActionWrite.APPLIED);
        handler = new SecurityDecisionEnforcementHandler(
                actionRepository,
                securityLearningService,
                blockedUserRecorder,
                blockingSignalBroadcaster,
                null,
                Runnable::run,
                () -> aiSecurityDecisionObservationWriter);
    }

    @Test
    @DisplayName("BLOCK decision should save action, set blocked flag, and register block")
    void blockDecision_shouldSaveAndSetBlockedFlag() {
        // given
        SecurityEvent event = SecurityEvent.builder()
                .userId("user-1")
                .sourceIp("10.0.0.1")
                .userAgent("TestAgent")
                .build();
        SecurityEventContext context = SecurityEventContext.builder()
                .securityEvent(event)
                .build();

        ProcessingResult processingResult = ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.BLOCK.name())
                .riskScore(0.95)
                .confidence(0.9)
                .reasoning("Malicious activity detected")
                .build();
        context.addMetadata("processingResult", processingResult);

        // when
        boolean result = handler.handle(context);

        // then
        assertThat(result).isTrue();
        verify(actionRepository).writeFinalAction(eq("user-1"), eq(ZeroTrustAction.BLOCK), anyMap());
        verify(actionRepository).setBlockedFlag("user-1");
        verify(blockingSignalBroadcaster).registerBlockAndAwait("user-1");
    }

    private static SecurityEventContext challengeWithoutAModel(Map<String, Object> facts) {
        SecurityEvent event = SecurityEvent.builder().userId("alice").build();
        facts.forEach(event::addMetadata);
        SecurityEventContext context = SecurityEventContext.builder().securityEvent(event).build();
        context.addMetadata("processingResult", ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.CHALLENGE.name())
                .llmDecisionPresent(false)
                .build());
        return context;
    }

    @Test
    @DisplayName("A synchronous request no model decided is recorded as undecided and restricts nobody")
    void aSynchronousRequestNoModelDecidedRestrictsNobody() {
        SecurityEventContext context = challengeWithoutAModel(Map.of("protectableSync", true));

        assertThat(handler.handle(context)).isTrue();

        assertThat(context.getSecurityEvent().getMetadata()).containsEntry("runtimeEnforcementMode", "ENFORCE");
        verify(actionRepository, never()).writeFinalAction(anyString(), any(ZeroTrustAction.class), anyMap());
        verify(aiSecurityDecisionObservationWriter).recordDecision(any(), any(), eq(ZeroTrustAction.PENDING_ANALYSIS));
    }

    @Test
    @DisplayName("Without a model an asynchronous request and an agent's keep their CHALLENGE")
    void withoutAModelAnAsynchronousRequestAndAnAgentsKeepTheirChallenge() {
        assertThat(handler.handle(challengeWithoutAModel(Map.of("protectableSync", false)))).isTrue();
        verify(actionRepository).writeFinalAction(eq("alice"), eq(ZeroTrustAction.CHALLENGE), anyMap());

        assertThat(handler.handle(challengeWithoutAModel(Map.of("protectableSync", true,
                "executionSubjectKind", "DELEGATED_AGENT", "agentId", "report-agent")))).isTrue();
        verify(actionRepository).writeFinalAction(eq("alice::agent::report-agent"), eq(ZeroTrustAction.CHALLENGE), anyMap());
    }

    @Test
    @DisplayName("An agent's decision for a person is kept under the agent's key, never the person's")
    void anAgentsBlockForAPersonIsKeptUnderTheAgentsKey() {
        SecurityEvent event = SecurityEvent.builder()
                .userId("alice")
                .sourceIp("10.60.1.43")
                .userAgent("report-agent/1.0")
                .build();
        event.addMetadata("executionSubjectKind", "DELEGATED_AGENT");
        event.addMetadata("agentId", "report-agent");
        SecurityEventContext context = SecurityEventContext.builder().securityEvent(event).build();
        context.addMetadata("processingResult", ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.BLOCK.name())
                .riskScore(0.97)
                .confidence(0.9)
                .reasoning("Export outside the delegation")
                .build());

        assertThat(handler.handle(context)).isTrue();

        verify(actionRepository).writeFinalAction(eq("alice::agent::report-agent"), eq(ZeroTrustAction.BLOCK), anyMap());
        // What the enforcement did reaches the decision record written after it.
        assertThat(event.getMetadata()).containsEntry(AgentDecisionRecord.ENFORCEMENT_OUTCOME,
                AgentDecisionRecord.APPLIED);
        verify(actionRepository).setBlockedFlag("alice::agent::report-agent");
        verify(blockingSignalBroadcaster).registerBlockAndAwait("alice::agent::report-agent");
        verify(actionRepository, never()).writeFinalAction(eq("alice"), any(ZeroTrustAction.class), anyMap());
        verify(actionRepository, never()).setBlockedFlag("alice");
        // The agent is no blocked person: its suspension is the agent's, not the people's block list.
        verify(blockedUserRecorder, never()).recordBlock(any(), any(), any(), any(), any(), any(), any());
        verify(blockedUserRecorder, never()).recordBlock(any(), any(), any(), any(), any(), any(), any(), any());
        verify(blockedUserRecorder, never()).recordBlock(any(), any(), any(), any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("An agent's BLOCK stops the agent, and the steps reach the decision record")
    void anAgentsBlockStopsTheAgentAndTheStepsReachTheDecisionRecord() {
        AgentContainmentService containment = mock(AgentContainmentService.class);
        when(containment.onBlock(any(SecurityEvent.class), anyString()))
                .thenReturn(List.of("DELEGATION_REVOKED", "TOKENS_REVOKED(1)", "DELEGATOR_NOTIFIED(MAIL)"));
        handler.setAgentContainment(containment);
        SecurityEvent event = SecurityEvent.builder().userId("alice").build();
        event.addMetadata("executionSubjectKind", "DELEGATED_AGENT");
        event.addMetadata("agentId", "report-agent");
        SecurityEventContext context = SecurityEventContext.builder().securityEvent(event).build();
        context.addMetadata("processingResult", ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.BLOCK.name())
                .riskScore(0.97)
                .confidence(0.9)
                .reasoning("Export outside the delegation")
                .build());

        assertThat(handler.handle(context)).isTrue();

        verify(containment).onBlock(event, "Export outside the delegation");
        assertThat(event.getMetadata()).containsEntry(AgentContainmentService.CONTAINMENT,
                "DELEGATION_REVOKED; TOKENS_REVOKED(1); DELEGATOR_NOTIFIED(MAIL)");
    }

    @Test
    @DisplayName("A decision that narrows an agent's scope adds its step after the stop's")
    void aNarrowingStepFollowsTheAgentsStopInTheDecisionRecord() {
        AgentContainmentService containment = mock(AgentContainmentService.class);
        when(containment.onBlock(any(SecurityEvent.class), anyString())).thenReturn(List.of("DELEGATION_REVOKED"));
        handler.setAgentContainment(containment);
        AgentScopeService scopes = mock(AgentScopeService.class);
        when(scopes.onDecision(any(SecurityEvent.class), any(ProcessingResult.class)))
                .thenReturn(Optional.of("SCOPE_NARROWED(READ until 2026-10-24T04:00:00Z)"));
        handler.setAgentScopes(scopes);
        SecurityEvent event = SecurityEvent.builder().userId("alice").build();
        event.addMetadata("executionSubjectKind", "DELEGATED_AGENT");
        event.addMetadata("agentId", "report-agent");
        SecurityEventContext context = SecurityEventContext.builder().securityEvent(event).build();
        context.addMetadata("processingResult", ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.BLOCK.name())
                .riskScore(0.97)
                .confidence(0.9)
                .reasoning("Export outside the delegation")
                .build());

        assertThat(handler.handle(context)).isTrue();

        assertThat(event.getMetadata()).containsEntry(AgentContainmentService.CONTAINMENT,
                "DELEGATION_REVOKED; SCOPE_NARROWED(READ until 2026-10-24T04:00:00Z)");
    }

    @Test
    @DisplayName("A decision that changes the subject's risk level is sent to every emitter; one that does not is not")
    void aDecisionThatChangesTheRiskLevelIsSentOut() {
        List<RiskSignal> sent = new ArrayList<>();
        RiskSignalEmitter failing = signal -> {
            throw new IllegalStateException("receiver down");
        };
        handler.setRiskSignalEmitters(List.of(failing, sent::add));
        when(actionRepository.getPreviousActionFromHash("user-1")).thenReturn(ZeroTrustAction.ALLOW,
                ZeroTrustAction.BLOCK);

        handler.handle(blockContext());
        handler.handle(blockContext());

        assertThat(sent).singleElement().satisfies(signal -> {
            assertThat(signal.userId()).isEqualTo("user-1");
            assertThat(signal.previousLevel()).isEqualTo(RiskSignal.LOW);
            assertThat(signal.currentLevel()).isEqualTo(RiskSignal.HIGH);
            assertThat(signal.action()).isEqualTo(ZeroTrustAction.BLOCK);
            assertThat(signal.reason()).isEqualTo("Malicious activity detected");
        });
    }

    @Test
    @DisplayName("In the report-only mode an agent's BLOCK stops, narrows and sends nothing")
    void inTheReportOnlyModeAnAgentsBlockIsObservedOnly() {
        SecurityZeroTrustProperties shadow = new SecurityZeroTrustProperties();
        shadow.setMode(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
        SecurityDecisionEnforcementHandler observing = new SecurityDecisionEnforcementHandler(actionRepository,
                securityLearningService, blockedUserRecorder, blockingSignalBroadcaster, shadow, Runnable::run,
                () -> aiSecurityDecisionObservationWriter);
        AgentContainmentService containment = mock(AgentContainmentService.class);
        AgentScopeService scopes = mock(AgentScopeService.class);
        List<RiskSignal> sent = new ArrayList<>();
        observing.setAgentContainment(containment);
        observing.setAgentScopes(scopes);
        observing.setRiskSignalEmitters(List.of(sent::add));
        SecurityEventContext context = blockContext();
        context.getSecurityEvent().addMetadata("executionSubjectKind", "DELEGATED_AGENT");
        context.getSecurityEvent().addMetadata("agentId", "report-agent");

        assertThat(observing.handle(context)).isTrue();

        verify(containment, never()).onBlock(any(SecurityEvent.class), any());
        verify(scopes, never()).onDecision(any(), any());
        assertThat(sent).isEmpty();
        verify(actionRepository, never()).writeFinalAction(anyString(), any(ZeroTrustAction.class), anyMap());
        assertThat(context.getSecurityEvent().getMetadata()).containsEntry(AgentDecisionRecord.ENFORCEMENT_OUTCOME,
                AgentDecisionRecord.OBSERVED_ONLY);
    }

    private static SecurityEventContext blockContext() {
        SecurityEvent event = SecurityEvent.builder().userId("user-1").sourceIp("10.0.0.1").userAgent("TestAgent")
                .build();
        SecurityEventContext context = SecurityEventContext.builder().securityEvent(event).build();
        context.addMetadata("processingResult", ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.BLOCK.name())
                .riskScore(0.95)
                .confidence(0.9)
                .reasoning("Malicious activity detected")
                .build());
        return context;
    }

    @Test
    @DisplayName("a BLOCK of a person named as the console's key is written under the person's key, never the console's")
    void aPersonNamedAsTheConsolesKeyIsBlockedUnderItsOwnKey() {
        String own = ZeroTrustUserKey.person("console::rcboss");
        SecurityEvent event = SecurityEvent.builder().userId("console::rcboss").build();
        SecurityEventContext context = SecurityEventContext.builder().securityEvent(event).build();
        context.addMetadata("processingResult", ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.BLOCK.name())
                .riskScore(0.97)
                .confidence(0.9)
                .reasoning("Impossible travel")
                .build());

        assertThat(handler.handle(context)).isTrue();

        verify(actionRepository).writeFinalAction(eq(own), eq(ZeroTrustAction.BLOCK), anyMap());
        verify(actionRepository).setBlockedFlag(own);
        verify(blockingSignalBroadcaster).registerBlockAndAwait(own);
        verify(blockedUserRecorder).recordBlock(any(), eq(own), any(), any(), any(), any(), any(), any(), any(), any());
        verify(actionRepository, never()).setBlockedFlag("console::rcboss");
    }

    @Test
    @DisplayName("A person's BLOCK stops no agent")
    void aPersonsBlockStopsNoAgent() {
        AgentContainmentService containment = mock(AgentContainmentService.class);
        handler.setAgentContainment(containment);
        SecurityEvent event = SecurityEvent.builder().userId("alice").build();
        SecurityEventContext context = SecurityEventContext.builder().securityEvent(event).build();
        context.addMetadata("processingResult", ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.BLOCK.name())
                .riskScore(0.97)
                .confidence(0.9)
                .reasoning("Impossible travel")
                .build());

        assertThat(handler.handle(context)).isTrue();

        verify(containment, never()).onBlock(any(SecurityEvent.class), any());
        assertThat(event.getMetadata()).doesNotContainKey(AgentContainmentService.CONTAINMENT);
        verify(blockedUserRecorder).recordBlock(any(), eq("alice"), any(), any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("an allowed request the learning promotion holds is held, not learned; another is learned")
    void allowedRequest_heldForPromotionIsNotLearned() {
        LearningPromotionService promotion = mock(LearningPromotionService.class);
        handler.setLearningPromotionService(promotion);
        SecurityEvent held = sessionEvent("request-held");
        SecurityEvent learned = sessionEvent("request-learned");
        when(promotion.holds(held)).thenReturn(true);
        when(promotion.holds(learned)).thenReturn(false);

        handler.handle(contextWith(held, allowed()));
        handler.handle(contextWith(learned, allowed()));

        verify(promotion).hold(held);
        verify(promotion, never()).hold(learned);
        verify(securityLearningService, never()).learnBaselineOnly(anyString(), any(), eq(held));
        verify(securityLearningService).learnBaselineOnly(eq("user-recorded"), any(), eq(learned));
    }

    @Test
    @DisplayName("the promotion is asked before the observations are committed, so the work profile can leave a "
            + "held request out")
    void promotionIsAskedBeforeTheObservationsAreCommitted() {
        ContextObservationRecorder recorder = mock(ContextObservationRecorder.class);
        SecurityDecisionEnforcementHandler recording = recordingHandler(recorder,
                new InMemorySecurityContextDataStore(), new SecurityZeroTrustProperties());
        LearningPromotionService promotion = mock(LearningPromotionService.class);
        recording.setLearningPromotionService(promotion);
        SecurityEvent event = sessionEvent("request-ordered");

        recording.handle(contextWith(event, allowed()));

        InOrder order = inOrder(promotion, recorder);
        order.verify(promotion).holds(event);
        order.verify(recorder).commit(eq(event), any(), anyBoolean());
    }

    @Test
    @DisplayName("the allowed request its user sent again after a step-up is learned as verified and is not held")
    void theRequestSentAgainAfterAStepUpIsLearnedAndNotHeld() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        SecurityDecisionEnforcementHandler recording = recordingHandler(recorder, store, new SecurityZeroTrustProperties());
        LearningPromotionService promotion = mock(LearningPromotionService.class);
        VerificationLearningService verification = mock(VerificationLearningService.class);
        recording.setLearningPromotionService(promotion);
        recording.setVerificationLearningService(verification);
        SecurityEvent resent = sessionEvent("request-resent");
        when(promotion.holds(resent)).thenAnswer(asked -> {
            resent.addMetadata("learningState", "HELD");
            return true;
        });
        when(verification.verifiedResend(resent)).thenReturn(true);
        List<Object> stateAtCommit = new ArrayList<>();
        recorder.stage(resent, ContextObservationRecorder.WORK_PROFILE, null,
                commit -> stateAtCommit.add(String.valueOf(resent.getMetadata().get("learningState"))));

        recording.handle(contextWith(resent, allowed()));

        assertThat(stateAtCommit).containsExactly("null");
        verify(promotion, never()).hold(any());
        verify(securityLearningService).learnBaselineOnly(eq("user-recorded"), any(), eq(resent));
    }

    @Test
    @DisplayName("the hold of an allowed request the application refused is given up, whether it was made or not")
    void theHoldOfARequestTheApplicationRefusedIsGivenUp() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        List<Runnable> learning = new ArrayList<>();
        SecurityDecisionEnforcementHandler recording = new SecurityDecisionEnforcementHandler(actionRepository,
                securityLearningService, blockedUserRecorder, blockingSignalBroadcaster, null, learning::add,
                () -> aiSecurityDecisionObservationWriter, store, recorder);
        LearningPromotionService promotion = mock(LearningPromotionService.class);
        recording.setLearningPromotionService(promotion);
        List<String> released = new ArrayList<>();
        when(promotion.holds(any())).thenReturn(true);
        when(promotion.release(any())).thenAnswer(asked -> {
            String requestId = String.valueOf(((SecurityEvent) asked.getArgument(0)).getMetadata().get("requestId"));
            return (Runnable) () -> released.add(requestId);
        });
        SecurityEvent refusedLater = export("request-refused-after-the-hold");
        SecurityEvent refusedFirst = export("request-refused-before-the-hold");

        recording.handle(contextWith(refusedLater, allowed()));
        learning.remove(0).run();
        verify(promotion).hold(refusedLater);
        assertThat(released).isEmpty();
        recorder.reopenRefused(refusedLater);
        assertThat(released).containsExactly("request-refused-after-the-hold");

        recording.handle(contextWith(refusedFirst, allowed()));
        recorder.reopenRefused(refusedFirst);
        learning.remove(0).run();
        verify(promotion, never()).hold(refusedFirst);
    }

    /**
     * Challenged before it ran, verified and sent again: the request ran once and is learned once. Verified and never
     * sent again, or sent again and challenged again, it is not learned.
     */
    @Test
    @DisplayName("a synchronous request challenged, verified and sent again is learned once, by its ALLOW")
    void aSynchronousRequestVerifiedAndSentAgainIsLearnedOnce() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        DefaultProtectableWorkProfileCollector profile = new DefaultProtectableWorkProfileCollector(store, recorder);
        SecurityDecisionEnforcementHandler recording = recordingHandler(recorder, store, new SecurityZeroTrustProperties());
        VerificationLearningService verification =
                new VerificationLearningService(store, securityLearningService, profile, null);
        recording.setVerificationLearningService(verification);
        ProcessingResult challenge = ProcessingResult.builder().success(true).action(ZeroTrustAction.CHALLENGE.name())
                .riskScore(0.6).confidence(0.8).reasoning("r").build();

        for (String requestId : List.of("request-first", "request-challenged-again")) {
            SecurityEvent challenged = export(requestId);
            profile.collect(challenged);
            recording.handle(contextWith(challenged, challenge));
            assertThat(verification.learnStepUp("user-recorded", requestId)).isTrue();
        }
        assertThat(store.getRecentWorkProfileObservations("tenant-acme", "user-recorded", 10)).isEmpty();
        verify(securityLearningService, never()).learnAndStore(any(), any(), any());

        SecurityEvent allowed = export("request-allowed");
        SecurityEvent later = export("request-later");
        for (SecurityEvent event : List.of(allowed, later)) {
            event.addMetadata("challengeVerifiedInContextAt", "2026-12-01T09:00:00Z");
            profile.collect(event);
            recording.handle(contextWith(event, allowed()));
        }

        verify(securityLearningService).learnBaselineOnly(eq("user-recorded"), any(), eq(allowed));
        verify(securityLearningService).learnBaselineOnly(eq("user-recorded"), any(), eq(later));
        assertThat(allowed.getMetadata()).containsEntry("verifiedBy", "STEP_UP");
        assertThat(later.getMetadata()).doesNotContainKey("verifiedBy");
        assertThat(store.getRecentWorkProfileObservations("tenant-acme", "user-recorded", 10))
                .extracting(line -> line.split("\\|", -1)[22]).containsExactly("0.5", "1.0");
        verify(securityLearningService, never()).learnAndStore(any(), any(), any());
        verify(securityLearningService, never()).learnVerifiedResend(any(), any(), any());
    }

    private static SecurityEvent export(String requestId) {
        SecurityEvent event = sessionEvent(requestId);
        event.addMetadata("tenantId", "tenant-acme");
        event.addMetadata("httpMethod", "POST");
        event.addMetadata("requestPath", "/api/projects/HX-310/exports");
        event.addMetadata("actionFamily", "EXPORT");
        event.addMetadata("isProtectable", true);
        event.addMetadata("granted", true);
        event.addMetadata("className", "ops.Documents");
        event.addMetadata("methodName", "exportDocuments");
        event.addMetadata("requestItems", 180);
        event.addMetadata("protectableSync", true);
        event.addMetadata("methodExecutionOutcome", "NOT_RUN");
        return event;
    }

    @Test
    @DisplayName("a verified request is taken only by an ALLOW that is applied")
    void onlyAnAppliedAllowTakesTheVerifiedRequest() {
        VerificationLearningService verification = mock(VerificationLearningService.class);
        handler.setVerificationLearningService(verification);
        ProcessingResult challenged = ProcessingResult.builder().success(true).action(ZeroTrustAction.CHALLENGE.name())
                .riskScore(0.6).confidence(0.8).reasoning("r").build();
        SecurityEvent shadowed = sessionEvent("request-shadowed");
        shadowed.addMetadata("decisionBoundaryMode", "SHADOW");

        handler.handle(contextWith(sessionEvent("request-challenged-again"), challenged));
        handler.handle(contextWith(shadowed, allowed()));
        when(actionRepository.writeFinalAction(eq("user-recorded"), eq(ZeroTrustAction.ALLOW), anyMap()))
                .thenReturn(ZeroTrustActionRepository.FinalActionWrite.KEPT_STRICTER);
        handler.handle(contextWith(sessionEvent("request-kept-out"), allowed()));

        verify(verification, never()).verifiedResend(any());
    }

    @Test
    @DisplayName("an ALLOW kept out by a stricter action in effect is committed as not learnable and not learned")
    void anAllowKeptOutByAStricterActionLearnsNothing() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        List<String> recorded = new ArrayList<>();
        SecurityEvent event = sessionEvent("request-kept");
        recorder.stage(event, ContextObservationRecorder.WORK_PROFILE, null,
                commit -> recorded.add(commit.outcome() + " learnable=" + commit.learnable()));
        when(actionRepository.writeFinalAction(eq("user-recorded"), eq(ZeroTrustAction.ALLOW), anyMap()))
                .thenReturn(ZeroTrustActionRepository.FinalActionWrite.KEPT_STRICTER);

        recordingHandler(recorder, store, null).handle(contextWith(event, allowed()));

        assertThat(recorded).containsExactly("ALLOW learnable=false");
        verify(securityLearningService, never()).learnBaselineOnly(anyString(), any(), any());
    }

    @Test
    @DisplayName("an ALLOW kept out by an active restriction sends no risk signal: the subject is still restricted")
    void anAllowKeptOutByARestrictionSendsNoRiskSignal() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        SecurityDecisionEnforcementHandler handler = recordingHandler(recorder, store, null);
        RiskSignalEmitter emitter = mock(RiskSignalEmitter.class);
        handler.setRiskSignalEmitters(List.of(emitter));
        when(actionRepository.writeFinalAction(eq("user-recorded"), eq(ZeroTrustAction.ALLOW), anyMap()))
                .thenReturn(ZeroTrustActionRepository.FinalActionWrite.KEPT_STRICTER);

        handler.handle(contextWith(sessionEvent("request-kept-signal"), allowed()));

        verify(emitter, never()).emit(any(RiskSignal.class));
        verify(actionRepository, never()).getPreviousActionFromHash(anyString());
    }

    @Test
    @DisplayName("a result whose processing ownership lapses before its write is neither written nor learned")
    void aResultThatLostItsOwnershipBeforeTheWriteLearnsNothing() {
        SecurityContextDataStore store = mock(SecurityContextDataStore.class);
        // Asked when the result arrives, when its enforcement starts and right before its write.
        when(store.isEventProcessingOwner(anyString(), anyString())).thenReturn(true, true, false);
        SecurityDecisionEnforcementHandler owned = new SecurityDecisionEnforcementHandler(
                actionRepository, securityLearningService, blockedUserRecorder, blockingSignalBroadcaster, null,
                Runnable::run, () -> aiSecurityDecisionObservationWriter, store, null);
        SecurityEvent event = sessionEvent("request-lapsed");
        event.addMetadata(SecurityPlaneAgent.EVENT_PROCESSING_IDENTITY, "identity-lapsed");
        event.addMetadata(SecurityPlaneAgent.EVENT_PROCESSING_OWNER_TOKEN, "token-lapsed");

        owned.handle(contextWith(event, allowed()));

        verify(actionRepository, never()).writeFinalAction(anyString(), any(ZeroTrustAction.class), anyMap());
        verify(actionRepository, never()).saveFinalAction(anyString(), any(ZeroTrustAction.class), anyMap());
        verify(securityLearningService, never()).learnBaselineOnly(anyString(), any(), any());
    }

    private static ProcessingResult allowed() {
        return ProcessingResult.builder().success(true).action(ZeroTrustAction.ALLOW.name()).riskScore(0.1)
                .confidence(0.9).reasoning("usual work").build();
    }

    @Test
    @DisplayName("the request a restriction stops is held to be learned once the user is verified")
    void restrictionDecision_holdsTheRequestForLearningAfterVerification() {
        VerificationLearningService verification = mock(VerificationLearningService.class);
        handler.setVerificationLearningService(verification);
        for (ZeroTrustAction action : List.of(ZeroTrustAction.CHALLENGE, ZeroTrustAction.ESCALATE,
                ZeroTrustAction.BLOCK, ZeroTrustAction.ALLOW)) {
            SecurityEvent event = SecurityEvent.builder()
                    .userId("user-held")
                    .sourceIp("10.0.0.9")
                    .userAgent("TestAgent")
                    .build();
            event.addMetadata("requestId", "request-" + action.name());
            SecurityEventContext context = SecurityEventContext.builder().securityEvent(event).build();
            context.addMetadata("processingResult", ProcessingResult.builder()
                    .success(true).action(action.name()).riskScore(0.6).confidence(0.8).reasoning("r").build());

            handler.handle(context);

            if (action == ZeroTrustAction.ALLOW) {
                verify(verification, never()).hold(any(), eq(ZeroTrustAction.ALLOW));
            } else {
                verify(verification).hold(event, action);
            }
        }
    }

    @Test
    @DisplayName("a restriction observed in a shadow boundary holds nothing")
    void shadowRestriction_holdsNothing() {
        VerificationLearningService verification = mock(VerificationLearningService.class);
        handler.setVerificationLearningService(verification);
        SecurityEvent event = SecurityEvent.builder().userId("user-shadow").sourceIp("10.0.0.9").userAgent("A").build();
        event.addMetadata("decisionBoundaryMode", "SHADOW");
        SecurityEventContext context = SecurityEventContext.builder().securityEvent(event).build();
        context.addMetadata("processingResult", ProcessingResult.builder()
                .success(true).action(ZeroTrustAction.CHALLENGE.name()).riskScore(0.6).confidence(0.8).reasoning("r")
                .build());

        handler.handle(context);

        verify(verification, never()).hold(any(), any());
    }

    @Test
    @DisplayName("ALLOW decision should trigger learning")
    void allowDecision_shouldTriggerLearning() throws Exception {
        // given
        SecurityEvent event = SecurityEvent.builder()
                .userId("user-2")
                .sourceIp("10.0.0.2")
                .userAgent("TestAgent")
                .build();
        SecurityEventContext context = SecurityEventContext.builder()
                .securityEvent(event)
                .build();

        ProcessingResult processingResult = ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.ALLOW.name())
                .riskScore(0.1)
                .confidence(0.95)
                .build();
        context.addMetadata("processingResult", processingResult);

        // when
        boolean result = handler.handle(context);

        // then
        assertThat(result).isTrue();
        verify(actionRepository).writeFinalAction(eq("user-2"), eq(ZeroTrustAction.ALLOW), anyMap());
        verify(actionRepository, never()).setBlockedFlag(anyString());
    }

    @Test
    @DisplayName("ALLOW decision should schedule baseline learning on the supplied executor")
    void allowDecision_shouldUseConfiguredBaselineLearningExecutor() {
        List<Runnable> submittedTasks = new ArrayList<>();
        Executor capturingExecutor = submittedTasks::add;
        SecurityDecisionEnforcementHandler executorBackedHandler = new SecurityDecisionEnforcementHandler(
                actionRepository,
                securityLearningService,
                blockedUserRecorder,
                blockingSignalBroadcaster,
                null,
                capturingExecutor,
                () -> aiSecurityDecisionObservationWriter);

        SecurityEvent event = SecurityEvent.builder()
                .userId("user-executor")
                .sourceIp("10.0.0.2")
                .userAgent("TestAgent")
                .build();
        SecurityEventContext context = SecurityEventContext.builder()
                .securityEvent(event)
                .build();
        ProcessingResult processingResult = ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.ALLOW.name())
                .riskScore(0.1)
                .confidence(0.95)
                .build();
        context.addMetadata("processingResult", processingResult);

        boolean result = executorBackedHandler.handle(context);

        assertThat(result).isTrue();
        assertThat(submittedTasks).hasSize(1);
        verify(securityLearningService, never()).learnBaselineOnly(anyString(), any(), any());

        submittedTasks.get(0).run();

        verify(securityLearningService).learnBaselineOnly(eq("user-executor"), any(), eq(event));
    }

    @Test
    @DisplayName("Default handler should accept active context")
    void canHandle_shouldAcceptActiveContext() {
        SecurityEvent event = SecurityEvent.builder()
                .userId("user-3")
                .build();
        SecurityEventContext context = SecurityEventContext.builder()
                .securityEvent(event)
                .build();

        // when
        boolean canHandle = handler.canHandle(context);

        // then
        assertThat(canHandle).isTrue();
    }

    @Test
    @DisplayName("Failed context with processingResult should still be handled for observation")
    void canHandle_failedContextWithProcessingResult_shouldAcceptForObservation() {
        SecurityEvent event = SecurityEvent.builder()
                .userId("user-failed-result")
                .build();
        SecurityEventContext context = SecurityEventContext.builder()
                .securityEvent(event)
                .build();
        context.addMetadata("processingResult", ProcessingResult.builder()
                .success(false)
                .message("LLM execution failed")
                .build());
        context.markAsFailed("LLM execution failed");

        boolean canHandle = handler.canHandle(context);

        assertThat(canHandle).isTrue();
    }

    @Test
    @DisplayName("Null processingResult should pass through")
    void nullProcessingResult_shouldPassThrough() {
        // given
        SecurityEvent event = SecurityEvent.builder()
                .userId("user-4")
                .build();
        SecurityEventContext context = SecurityEventContext.builder()
                .securityEvent(event)
                .build();
        // no processingResult in metadata

        // when
        boolean result = handler.handle(context);

        // then
        assertThat(result).isTrue();
        verify(actionRepository, never()).saveAction(anyString(), any(ZeroTrustAction.class), anyMap());
    }

    @Test
    @DisplayName("getOrder should return 55")
    void getOrder_shouldReturn55() {
        // when
        int order = handler.getOrder();

        // then
        assertThat(order).isEqualTo(55);
    }

    @Test
    @DisplayName("the final outcome commits the request's context observations once")
    void theFinalOutcomeCommitsTheContextObservationsOnce() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        List<String> recorded = new ArrayList<>();
        SecurityDecisionEnforcementHandler recordingHandler = recordingHandler(recorder, store, null);
        SecurityEvent event = sessionEvent("request-allow");
        recorder.stage(event, ContextObservationRecorder.WORK_PROFILE, null,
                commit -> recorded.add(commit.outcome() + " learnable=" + commit.learnable()));

        recordingHandler.handle(contextWith(event, ProcessingResult.builder().success(true)
                .action(ZeroTrustAction.ALLOW.name()).build()));
        recordingHandler.handle(contextWith(event, ProcessingResult.builder().success(true)
                .action(ZeroTrustAction.ALLOW.name()).build()));

        assertThat(recorded).containsExactly("ALLOW learnable=true");
        assertThat(store.getRecentSessionDecisions("session-recorded", 10)).hasSize(1);
    }

    @Test
    @DisplayName("a request without a decision keeps its narrative and learns nothing")
    void aRequestWithoutADecisionKeepsItsNarrativeOnly() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        List<String> recorded = new ArrayList<>();
        SecurityEvent failed = sessionEvent("request-failed");
        recorder.stage(failed, ContextObservationRecorder.SESSION_NARRATIVE, null,
                commit -> recorded.add(commit.outcome() + " learnable=" + commit.learnable()));

        recordingHandler(recorder, store, null).handle(contextWith(failed,
                ProcessingResult.builder().success(false).build()));

        assertThat(recorded).containsExactly("null learnable=false");
        assertThat(store.getRecentSessionDecisions("session-recorded", 10)).isEmpty();
    }

    @Test
    @DisplayName("a shadow decision is recorded in the session but learns nothing")
    void aShadowDecisionLearnsNothing() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        List<String> recorded = new ArrayList<>();
        SecurityZeroTrustProperties shadowProperties = new SecurityZeroTrustProperties();
        shadowProperties.setMode(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
        SecurityEvent event = sessionEvent("request-shadow");
        recorder.stage(event, ContextObservationRecorder.WORK_PROFILE, null,
                commit -> recorded.add(commit.outcome() + " learnable=" + commit.learnable()));

        recordingHandler(recorder, store, shadowProperties).handle(contextWith(event,
                ProcessingResult.builder().success(true).action(ZeroTrustAction.ALLOW.name()).build()));

        assertThat(recorded).containsExactly("ALLOW learnable=false");
        assertThat(store.getRecentSessionDecisions("session-recorded", 10)).hasSize(1);
    }

    @Test
    @DisplayName("a restored persisted decision commits the request's context observations under it")
    void aRestoredDecisionCommitsTheContextObservations() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        List<String> recorded = new ArrayList<>();
        SecurityEvent event = sessionEvent("request-restore");
        recorder.stage(event, ContextObservationRecorder.WORK_PROFILE, null,
                commit -> recorded.add(commit.outcome() + " learnable=" + commit.learnable()));

        recordingHandler(recorder, store, null).restoreFinalDecision(event,
                new AiSecurityDecisionObservationWriter.PersistedFinalDecision("observation-restore", null,
                        "user-recorded", "CHALLENGE", null, "generation-1", "request-restore"));

        assertThat(recorded).containsExactly("CHALLENGE learnable=false");
        assertThat(store.getRecentSessionDecisions("session-recorded", 10)).hasSize(1);
    }

    @Test
    @DisplayName("The result of a request taken in before its account was deleted is observed, not enforced")
    void aResultOfARequestOfADeletedAccountIsObservedNotEnforced() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        DeletedAccountWriteFence fence = new DeletedAccountWriteFence(store, Duration.ofMinutes(13));
        VerificationLearningService verification = mock(VerificationLearningService.class);
        SecurityDecisionEnforcementHandler fenced = recordingHandler(recorder, store, null);
        fenced.setDeletedAccountWriteFence(fence);
        fenced.setVerificationLearningService(verification);
        List<String> recorded = new ArrayList<>();
        SecurityEvent late = sessionEvent("request-of-the-deleted-account");
        late.addMetadata(DeletedAccountWriteFence.TAKEN_IN_AT, System.currentTimeMillis() - 1_000);
        recorder.stage(late, ContextObservationRecorder.WORK_PROFILE, null,
                commit -> recorded.add(commit.outcome() + " learnable=" + commit.learnable()));
        fence.markDeleted("user-recorded");

        assertThat(fenced.handle(contextWith(late, ProcessingResult.builder().success(true)
                .action(ZeroTrustAction.BLOCK.name()).build()))).isTrue();

        verify(aiSecurityDecisionObservationWriter).recordDecision(eq(late), any(), eq(ZeroTrustAction.BLOCK));
        verify(actionRepository, never()).writeFinalAction(anyString(), any(ZeroTrustAction.class), anyMap());
        verify(actionRepository, never()).setBlockedFlag(anyString());
        verify(verification, never()).hold(any(), any());
        assertThat(recorded).containsExactly("BLOCK learnable=false");
        assertThat(fence.discardedWrites()).containsEntry(DeletedAccountWriteFence.ENFORCEMENT, 1L);

        SecurityEvent later = sessionEvent("request-of-a-later-account");
        later.addMetadata(DeletedAccountWriteFence.TAKEN_IN_AT, System.currentTimeMillis() + 1_000);
        fenced.handle(contextWith(later, ProcessingResult.builder().success(true)
                .action(ZeroTrustAction.BLOCK.name()).build()));

        verify(actionRepository).writeFinalAction(eq("user-recorded"), eq(ZeroTrustAction.BLOCK), anyMap());
        verify(verification).hold(later, ZeroTrustAction.BLOCK);
    }

    @Test
    @DisplayName("A promotion hold that runs after the purge of its request's account holds nothing")
    void aPromotionHoldThatRunsAfterThePurgeHoldsNothing() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        DeletedAccountWriteFence fence = new DeletedAccountWriteFence(store, Duration.ofMinutes(13));
        LearningPromotionService promotion = mock(LearningPromotionService.class);
        List<Runnable> learning = new ArrayList<>();
        SecurityDecisionEnforcementHandler deferred = new SecurityDecisionEnforcementHandler(actionRepository,
                securityLearningService, blockedUserRecorder, blockingSignalBroadcaster, null, learning::add,
                () -> aiSecurityDecisionObservationWriter, store, null);
        deferred.setLearningPromotionService(promotion);
        deferred.setDeletedAccountWriteFence(fence);
        SecurityEvent held = sessionEvent("request-held-before-the-deletion");
        held.addMetadata(DeletedAccountWriteFence.TAKEN_IN_AT, System.currentTimeMillis() - 1_000);
        when(promotion.holds(held)).thenReturn(true);

        deferred.handle(contextWith(held, ProcessingResult.builder().success(true)
                .action(ZeroTrustAction.ALLOW.name()).build()));
        fence.markDeleted("user-recorded");
        learning.forEach(Runnable::run);

        verify(actionRepository).writeFinalAction(eq("user-recorded"), eq(ZeroTrustAction.ALLOW), anyMap());
        verify(promotion, never()).hold(any());
        assertThat(fence.discardedWrites()).containsEntry(DeletedAccountWriteFence.ENFORCEMENT, 1L);
    }

    /** A handler whose learning executor keeps the tasks handed to it until the test runs them. */
    private SecurityDecisionEnforcementHandler handlerKeeping(List<Runnable> learning,
                                                              LearningPromotionService promotion) {
        SecurityDecisionEnforcementHandler keeping = new SecurityDecisionEnforcementHandler(actionRepository,
                securityLearningService, blockedUserRecorder, blockingSignalBroadcaster, null, learning::add,
                () -> aiSecurityDecisionObservationWriter, new InMemorySecurityContextDataStore(), null);
        keeping.setLearningPromotionService(promotion);
        return keeping;
    }

    @Test
    @DisplayName("The baseline learning and the promotion hold work on a copy of the event taken at the "
            + "hand-over")
    void theLearningAfterTheEnforcementWorksOnACopyOfTheEvent() {
        List<Runnable> learning = new ArrayList<>();
        LearningPromotionService promotion = mock(LearningPromotionService.class);
        SecurityDecisionEnforcementHandler keeping = handlerKeeping(learning, promotion);
        SecurityEvent held = sessionEvent("request-qf55-held");
        SecurityEvent learned = sessionEvent("request-qf55-learned");
        when(promotion.holds(held)).thenReturn(true);
        List<SecurityEvent> handedOver = new ArrayList<>();
        doAnswer(invocation -> {
            SecurityEvent event = invocation.getArgument(0);
            handedOver.add(event);
            event.addMetadata("writtenByTheLearning", true);
            return null;
        }).when(promotion).hold(any());
        doAnswer(invocation -> {
            SecurityEvent event = invocation.getArgument(2);
            handedOver.add(event);
            event.addMetadata("writtenByTheLearning", true);
            return null;
        }).when(securityLearningService).learnBaselineOnly(anyString(), any(), any());

        keeping.handle(contextWith(held, allowed()));
        keeping.handle(contextWith(learned, allowed()));
        // The next handlers go on with the request's event while the learning executor works.
        held.addMetadata("SealedEvidenceCaptureHandler_executionTime", 1L);
        learned.addMetadata("SealedEvidenceCaptureHandler_executionTime", 1L);
        learning.forEach(Runnable::run);

        assertThat(handedOver).hasSize(2);
        assertThat(handedOver.get(0)).isNotSameAs(held);
        assertThat(handedOver.get(1)).isNotSameAs(learned);
        assertThat(handedOver).extracting(event -> event.getMetadata().get("requestId"))
                .containsExactly("request-qf55-held", "request-qf55-learned");
        assertThat(handedOver).allSatisfy(event -> assertThat(event.getMetadata())
                .containsKey(AgentDecisionRecord.ENFORCEMENT_OUTCOME)
                .doesNotContainKey("SealedEvidenceCaptureHandler_executionTime"));
        assertThat(held.getMetadata()).doesNotContainKey("writtenByTheLearning");
        assertThat(learned.getMetadata()).doesNotContainKey("writtenByTheLearning");
    }

    @Test
    @DisplayName("The promotion hold reads the event through while the next handlers write on the request's "
            + "event")
    void thePromotionHoldReadsTheEventThroughWhileTheNextHandlersWrite() throws Exception {
        List<Runnable> learning = new ArrayList<>();
        LearningPromotionService promotion = mock(LearningPromotionService.class);
        SecurityDecisionEnforcementHandler keeping = handlerKeeping(learning, promotion);
        SecurityEvent held = sessionEvent("request-qf55-hold-race");
        // The decision path leaves the event's metadata in an insertion-ordered map with no lock.
        held.setMetadata(new LinkedHashMap<>(held.getMetadata()));
        held.addMetadata("requestPath", "/api/orders");
        when(promotion.holds(held)).thenReturn(true);
        CountDownLatch halfWay = new CountDownLatch(1);
        CountDownLatch written = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        doAnswer(invocation -> {
            SecurityEvent kept = invocation.getArgument(0);
            // As HeldRequestRecords.encode does, the hold reads the event's metadata through.
            Iterator<Map.Entry<String, Object>> reading = kept.getMetadata().entrySet().iterator();
            reading.next();
            halfWay.countDown();
            written.await(10, TimeUnit.SECONDS);
            try {
                while (reading.hasNext()) {
                    reading.next();
                }
            } catch (RuntimeException e) {
                failure.set(e);
            }
            return null;
        }).when(promotion).hold(any());

        keeping.handle(contextWith(held, allowed()));
        ExecutorService learningThread = Executors.newSingleThreadExecutor();
        try {
            Future<?> hold = learningThread.submit(learning.get(0));
            assertThat(halfWay.await(10, TimeUnit.SECONDS)).isTrue();
            // The request thread goes on: the next handler writes its timing on the request's event.
            held.addMetadata("SealedEvidenceCaptureHandler_executionTime", 1L);
            written.countDown();
            hold.get(10, TimeUnit.SECONDS);
        } finally {
            learningThread.shutdownNow();
        }

        assertThat(failure.get()).isNull();
        verify(promotion).hold(any());
    }

    private SecurityDecisionEnforcementHandler recordingHandler(ContextObservationRecorder recorder,
                                                               InMemorySecurityContextDataStore store,
                                                               SecurityZeroTrustProperties properties) {
        return new SecurityDecisionEnforcementHandler(
                actionRepository,
                securityLearningService,
                blockedUserRecorder,
                blockingSignalBroadcaster,
                properties,
                Runnable::run,
                () -> aiSecurityDecisionObservationWriter,
                store,
                recorder);
    }

    private static SecurityEvent sessionEvent(String requestId) {
        SecurityEvent event = SecurityEvent.builder()
                .userId("user-recorded")
                .sessionId("session-recorded")
                .sourceIp("10.0.0.20")
                .userAgent("TestAgent")
                .build();
        event.addMetadata("requestId", requestId);
        return event;
    }

    private static SecurityEventContext contextWith(SecurityEvent event, ProcessingResult result) {
        SecurityEventContext context = SecurityEventContext.builder().securityEvent(event).build();
        context.addMetadata("processingResult", result);
        return context;
    }

    @Test
    @DisplayName("SHADOW mode should skip saveAction, setBlockedFlag, and registerBlock")
    void shadowMode_shouldSkipEnforcementSideEffects() {
        // given
        SecurityZeroTrustProperties shadowProperties = new SecurityZeroTrustProperties();
        shadowProperties.setMode(SecurityZeroTrustProperties.EnforcementMode.SHADOW);

        SecurityDecisionEnforcementHandler shadowHandler = new SecurityDecisionEnforcementHandler(
                actionRepository,
                securityLearningService,
                blockedUserRecorder,
                blockingSignalBroadcaster,
                shadowProperties);

        SecurityEvent event = SecurityEvent.builder()
                .userId("user-shadow-block")
                .sourceIp("10.0.0.10")
                .userAgent("ShadowAgent")
                .build();
        SecurityEventContext context = SecurityEventContext.builder()
                .securityEvent(event)
                .build();

        ProcessingResult processingResult = ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.BLOCK.name())
                .riskScore(0.98)
                .confidence(0.95)
                .reasoning("Anomalous behavior detected in shadow")
                .build();
        context.addMetadata("processingResult", processingResult);

        // when
        boolean result = shadowHandler.handle(context);

        // then
        assertThat(result).isTrue();
        verify(actionRepository, never()).saveAction(anyString(), any(ZeroTrustAction.class), anyMap());
        verify(actionRepository, never()).setBlockedFlag(anyString());
        verify(blockingSignalBroadcaster, never()).registerBlock(anyString());
    }

    @Test
    @DisplayName("ENFORCE mode with explicit properties should still persist decision")
    void enforceMode_withExplicitProperties_shouldPersist() {
        // given
        SecurityZeroTrustProperties enforceProperties = new SecurityZeroTrustProperties();
        enforceProperties.setMode(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);

        SecurityDecisionEnforcementHandler enforceHandler = new SecurityDecisionEnforcementHandler(
                actionRepository,
                securityLearningService,
                blockedUserRecorder,
                blockingSignalBroadcaster,
                enforceProperties,
                Runnable::run,
                () -> aiSecurityDecisionObservationWriter);

        SecurityEvent event = SecurityEvent.builder()
                .userId("user-enforce-block")
                .sourceIp("10.0.0.20")
                .userAgent("EnforceAgent")
                .build();
        SecurityEventContext context = SecurityEventContext.builder()
                .securityEvent(event)
                .build();

        ProcessingResult processingResult = ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.BLOCK.name())
                .riskScore(0.97)
                .confidence(0.9)
                .reasoning("Enforce path block")
                .build();
        context.addMetadata("processingResult", processingResult);

        // when
        boolean result = enforceHandler.handle(context);

        // then
        assertThat(result).isTrue();
        verify(actionRepository).writeFinalAction(eq("user-enforce-block"), eq(ZeroTrustAction.BLOCK), anyMap());
        verify(actionRepository).setBlockedFlag("user-enforce-block");
        verify(blockingSignalBroadcaster).registerBlockAndAwait("user-enforce-block");
    }

    @Test
    @DisplayName("event-level SHADOW should record the LLM observation and skip enforcement and learning")
    void eventShadow_shouldRecordObservationAndSkipSideEffects() throws Exception {
        SecurityZeroTrustProperties enforceProperties = new SecurityZeroTrustProperties();
        enforceProperties.setMode(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
        List<Runnable> submittedTasks = new ArrayList<>();
        SecurityDecisionEnforcementHandler eventShadowHandler = new SecurityDecisionEnforcementHandler(
                actionRepository,
                securityLearningService,
                blockedUserRecorder,
                blockingSignalBroadcaster,
                enforceProperties,
                submittedTasks::add,
                () -> aiSecurityDecisionObservationWriter);

        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-shadow")
                .userId("user-shadow")
                .sourceIp("10.0.0.30")
                .userAgent("ShadowAgent")
                .metadata(new HashMap<>(Map.of("decisionBoundaryMode", "SHADOW")))
                .build();
        SecurityEventContext context = SecurityEventContext.builder()
                .securityEvent(event)
                .build();
        ProcessingResult processingResult = ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.ALLOW.name())
                .proposedAction(ZeroTrustAction.CHALLENGE.name())
                .llmAuditRiskScore(0.12d)
                .llmAuditConfidence(0.91d)
                .processingTimeMs(88L)
                .build();
        context.addMetadata("processingResult", processingResult);

        boolean result = eventShadowHandler.handle(context);

        assertThat(result).isTrue();
        assertThat(submittedTasks).isEmpty();
        verify(actionRepository, never()).saveAction(anyString(), any(ZeroTrustAction.class), anyMap());
        verify(actionRepository, never()).setBlockedFlag(anyString());
        verify(blockingSignalBroadcaster, never()).registerBlock(anyString());
        verify(securityLearningService, never()).learnBaselineOnly(anyString(), any(), any());
        verify(aiSecurityDecisionObservationWriter).recordDecision(event, processingResult, ZeroTrustAction.ALLOW);
    }

    @Test
    @DisplayName("unpersisted observation keeps the decision unenforced, retained for retry and re-analysis suspended")
    void unpersistedObservation_shouldRetainDecisionWithoutEnforcement() {
        SecurityZeroTrustProperties properties = new SecurityZeroTrustProperties();
        properties.getAnalysis().setAuditFailureCooldownMs(45_000L);
        when(aiSecurityDecisionObservationWriter.recordDecision(any(), any(), any())).thenReturn(null);
        when(aiSecurityDecisionObservationWriter.isStoreConfigured()).thenReturn(false);
        List<Runnable> learningTasks = new ArrayList<>();
        SecurityDecisionEnforcementHandler auditedHandler = new SecurityDecisionEnforcementHandler(
                actionRepository,
                securityLearningService,
                blockedUserRecorder,
                blockingSignalBroadcaster,
                properties,
                learningTasks::add,
                () -> aiSecurityDecisionObservationWriter);
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-unaudited")
                .userId("user-unaudited")
                .sessionId("session-unaudited")
                .sourceIp("10.0.0.40")
                .userAgent("AuditAgent")
                .build();
        SecurityEventContext context = SecurityEventContext.builder()
                .securityEvent(event)
                .build();
        ProcessingResult processingResult = ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.BLOCK.name())
                .reasoning("Decision without audit record")
                .build();
        context.addMetadata("processingResult", processingResult);
        String contextBindingHash = SessionFingerprintUtil.generateContextBindingHash(
                "session-unaudited", "10.0.0.40", "AuditAgent");

        boolean result = auditedHandler.handle(context);

        assertThat(result).isFalse();
        assertThat(context.getProcessingStatus()).isEqualTo(SecurityEventContext.ProcessingStatus.FAILED);
        verify(actionRepository, never()).saveFinalAction(anyString(), any(ZeroTrustAction.class), anyMap());
        verify(actionRepository, never()).saveAction(anyString(), any(ZeroTrustAction.class), anyMap());
        verify(actionRepository, never()).setBlockedFlag(anyString());
        verify(blockingSignalBroadcaster, never()).registerBlockAndAwait(anyString());
        verify(actionRepository).markDecisionAuditPending(
                "user-unaudited", contextBindingHash, Duration.ofMillis(45_000L));
        assertThat(learningTasks).isEmpty();
        assertThat(event.getMetadata())
                .containsEntry(SecurityDecisionEnforcementHandler.AUDIT_PENDING_PROCESSING_RESULT, processingResult)
                .containsEntry(SecurityPlaneAgent.PROCESSING_FAILURE_REPORTED, true);
    }

    @Test
    @DisplayName("persisted observation of a retained decision enforces it and releases the audit pending marker")
    void persistedRetainedDecision_shouldEnforceAndReleaseMarker() {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-recovered")
                .userId("user-recovered")
                .sessionId("session-recovered")
                .sourceIp("10.0.0.41")
                .userAgent("AuditAgent")
                .build();
        ProcessingResult processingResult = ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.CHALLENGE.name())
                .build();
        event.addMetadata(SecurityDecisionEnforcementHandler.AUDIT_PENDING_PROCESSING_RESULT, processingResult);
        SecurityEventContext context = SecurityEventContext.builder()
                .securityEvent(event)
                .build();
        context.addMetadata("processingResult", processingResult);
        String contextBindingHash = SessionFingerprintUtil.generateContextBindingHash(
                "session-recovered", "10.0.0.41", "AuditAgent");

        boolean result = handler.handle(context);

        assertThat(result).isTrue();
        verify(actionRepository).writeFinalAction(eq("user-recovered"), eq(ZeroTrustAction.CHALLENGE), anyMap());
        verify(actionRepository).clearDecisionAuditPending("user-recovered", contextBindingHash);
        assertThat(event.getMetadata()).doesNotContainKey(SecurityDecisionEnforcementHandler.AUDIT_PENDING_PROCESSING_RESULT);
    }
}
