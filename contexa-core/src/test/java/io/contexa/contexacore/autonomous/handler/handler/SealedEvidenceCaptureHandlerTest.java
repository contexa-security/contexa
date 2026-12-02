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

import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacore.SecurityEventContext;
import io.contexa.contexacore.autonomous.SecurityPlaneAgent;
import io.contexa.contexacore.autonomous.processor.ProcessingResult;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.std.components.prompt.PromptGenerationResult;
import io.contexa.contexacore.verification.capture.SealedEvidencePromptTraceStore;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionContext;
import io.contexa.contexacore.verification.evidence.CanonicalSecurityContextSerializer;
import io.contexa.contexacore.verification.evidence.SealedCaptureDecision;
import io.contexa.contexacore.verification.evidence.SealedEvidenceCaptureSampling;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackage;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageAssembler;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageIntegrity;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.DataIntegrityViolationException;
import tools.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class SealedEvidenceCaptureHandlerTest {

    private final ObjectMapper objectMapper = ContexaJsonMappers.mapper();
    private final SealedEvidencePackageIntegrity integrity = new SealedEvidencePackageIntegrity();
    private SealedEvidencePromptTraceStore traceStore;
    private SealedEvidencePackageAssembler assembler;
    private SealedEvidencePackageRepository repository;
    private QueuedExecutor captureExecutor;
    private SealedEvidenceCaptureHandler handler;

    @BeforeEach
    void setUp() {
        traceStore = new SealedEvidencePromptTraceStore();
        assembler = new SealedEvidencePackageAssembler(
                objectMapper,
                new CanonicalSecurityContextSerializer(objectMapper),
                integrity,
                traceStore);
        repository = mock(SealedEvidencePackageRepository.class);
        when(repository.findByCorrelationId(any())).thenReturn(Optional.empty());
        when(repository.findByIdempotencyKey(any())).thenReturn(Optional.empty());
        captureExecutor = new QueuedExecutor();
        handler = new SealedEvidenceCaptureHandler(assembler, repository, captureExecutor, null);
    }

    @Test
    @DisplayName("Handler runs right after decision enforcement")
    void handlerRunsRightAfterDecisionEnforcement() {
        assertThat(handler.getOrder()).isEqualTo(56);
        assertThat(handler.getOrder()).isGreaterThan(55).isLessThan(60);
    }

    @Test
    @DisplayName("Handle consumes the captured prompt trace and stores a sealed package off the decision thread")
    void handleConsumesTheCapturedPromptTraceAndStoresASealedPackageOffTheDecisionThread() {
        SecurityEvent event = event("req-100", "/api/orders");
        capture(event);
        traceStore.complete(event);
        SecurityEventContext context = decisionContext(event, "ALLOW");

        assertThat(handler.canHandle(context)).isTrue();
        assertThat(handler.handle(context)).isTrue();
        verifyNoInteractions(repository);

        captureExecutor.runAll();

        ArgumentCaptor<SealedEvidencePackage> saved = ArgumentCaptor.forClass(SealedEvidencePackage.class);
        verify(repository).save(saved.capture());
        SealedEvidencePackage evidencePackage = saved.getValue();
        assertThat(evidencePackage.getCorrelationId()).isEqualTo("req-100");
        assertThat(evidencePackage.getUserId()).isEqualTo("alice");
        assertThat(evidencePackage.getSystemPromptText()).isEqualTo("system prompt");
        assertThat(evidencePackage.getUserPromptText()).isEqualTo("user prompt");
        assertThat(evidencePackage.getRawSystemPrompt()).isEqualTo("raw system");
        assertThat(evidencePackage.getRawUserPrompt()).isEqualTo("raw user");
        assertThat(evidencePackage.getRequestFactsJson()).contains("/api/orders");
        assertThat(evidencePackage.getDecisionJson()).contains("ALLOW");
        assertThat(evidencePackage.getExpiresAt()).isAfter(evidencePackage.getCapturedAt());
        assertThat(integrity.evaluate(evidencePackage)).isEqualTo(SealedEvidencePackageIntegrity.Status.VERIFIED);
        assertThat(traceStore.find("req-100")).isNull();
        assertThat(context.getProcessingStatus()).isNotEqualTo(SecurityEventContext.ProcessingStatus.FAILED);
    }

    @Test
    @DisplayName("Capture uses the event state observed at enforcement time")
    void captureUsesTheEventStateObservedAtEnforcementTime() {
        SecurityEvent event = event("req-101", "/api/orders");
        capture(event);
        traceStore.complete(event);
        SecurityEventContext context = decisionContext(event, "ALLOW");

        handler.handle(context);
        event.addMetadata("requestPath", "/api/mutated-after-enforcement");
        captureExecutor.runAll();

        ArgumentCaptor<SealedEvidencePackage> saved = ArgumentCaptor.forClass(SealedEvidencePackage.class);
        verify(repository).save(saved.capture());
        assertThat(saved.getValue().getRequestFactsJson())
                .contains("/api/orders")
                .doesNotContain("/api/mutated-after-enforcement");
    }

    @Test
    @DisplayName("Missing prompt trace stores nothing")
    void missingPromptTraceStoresNothing() {
        SecurityEvent event = event("req-102", "/api/orders");

        assertThat(handler.handle(decisionContext(event, "ALLOW"))).isTrue();
        captureExecutor.runAll();

        verify(repository, never()).save(any());
    }

    /**
     * The prompt trace is handed out once, so a second capture of the same decision has nothing to assemble.
     * No lookup runs before the assembly; the database's unique key stays the last guard (duplicateInsertRaceIsAbsorbed).
     */
    @Test
    @DisplayName("A second capture of the same decision finds its trace consumed and stores nothing")
    void aSecondCaptureOfTheSameDecisionFindsItsTraceConsumedAndStoresNothing() {
        SecurityEvent event = event("req-103", "/api/orders");
        capture(event);
        traceStore.complete(event);
        SecurityEventContext context = decisionContext(event, "ALLOW");

        handler.handle(context);
        handler.handle(context);
        captureExecutor.runAll();

        verify(repository).save(any());
        verify(repository, never()).findByCorrelationId(any());
        verify(repository, never()).findByIdempotencyKey(any());
        assertThat(traceStore.find("req-103")).isNull();
    }

    /**
     * The processing owner is asked once, on the capture executor right before the package is stored, never on
     * the thread that enforces the decision.
     */
    @Test
    @DisplayName("The processing owner is asked once off the decision thread right before storing")
    void theProcessingOwnerIsAskedOnceOffTheDecisionThreadRightBeforeStoring() {
        SecurityContextDataStore dataStore = mock(SecurityContextDataStore.class);
        when(dataStore.isEventProcessingOwner("identity-119", "token-119")).thenReturn(true);
        SealedEvidenceCaptureHandler ownerAware =
                new SealedEvidenceCaptureHandler(assembler, repository, captureExecutor, dataStore);
        SecurityEvent event = event("req-119", "/api/orders");
        event.addMetadata(SecurityPlaneAgent.EVENT_PROCESSING_IDENTITY, "identity-119");
        event.addMetadata(SecurityPlaneAgent.EVENT_PROCESSING_OWNER_TOKEN, "token-119");
        capture(event);
        traceStore.complete(event);

        assertThat(ownerAware.handle(decisionContext(event, "ALLOW"))).isTrue();
        verifyNoInteractions(dataStore);

        captureExecutor.runAll();

        verify(dataStore, times(1)).isEventProcessingOwner("identity-119", "token-119");
        verify(repository).save(any());
    }

    /** A package the sampling leaves out is assembled, which consumes its trace, but not stored. */
    @Test
    @DisplayName("A package the sampling leaves out is not stored")
    void aPackageTheSamplingLeavesOutIsNotStored() {
        SealedEvidenceCaptureHandler sampled = new SealedEvidenceCaptureHandler(assembler, repository,
                captureExecutor, null, evidencePackage -> false);
        SecurityEvent event = event("req-sampled-out", "/api/orders");
        capture(event);
        traceStore.complete(event);

        assertThat(sampled.handle(decisionContext(event, "ALLOW"))).isTrue();
        captureExecutor.runAll();

        verify(repository, never()).save(any());
        assertThat(traceStore.find("req-sampled-out")).isNull();
    }

    /**
     * The sampling is asked with what the handler knows of the decision right after its enforcement, the
     * action it ended in and the signs of a risky allow, and its answer decides what is stored.
     */
    @Test
    @DisplayName("The sampling is asked with the decisions action and its signs")
    void theSamplingIsAskedWithTheDecisionsActionAndItsSigns() {
        List<SealedCaptureDecision> asked = new ArrayList<>();
        SealedEvidenceCaptureSampling stopsOnly = new SealedEvidenceCaptureSampling() {
            @Override
            public boolean shouldSeal(SealedEvidencePackage evidencePackage) {
                return false;
            }

            @Override
            public boolean shouldSeal(SealedEvidencePackage evidencePackage, SealedCaptureDecision decision) {
                asked.add(decision);
                return decision != null && decision.stopped();
            }
        };
        SealedEvidenceCaptureHandler weighing = new SealedEvidenceCaptureHandler(assembler, repository,
                captureExecutor, null, stopsOnly);
        SecurityEvent blocked = event("req-blocked", "/api/orders");
        capture(blocked);
        traceStore.complete(blocked);
        SecurityEvent allowed = event("req-allowed", "/api/orders");
        allowed.getMetadata().put("learningPersonalBaselineEstablished", false);
        capture(allowed);
        traceStore.complete(allowed);

        assertThat(weighing.handle(decisionContext(blocked, "BLOCK"))).isTrue();
        assertThat(weighing.handle(decisionContext(allowed, "ALLOW"))).isTrue();
        captureExecutor.runAll();

        assertThat(asked).extracting(SealedCaptureDecision::action).containsExactly("BLOCK", "ALLOW");
        assertThat(asked.get(0).stopped()).isTrue();
        assertThat(asked.get(1).baselineStatus()).as("the allowed decision's baseline was not established")
                .isEqualTo("NONE");
        ArgumentCaptor<SealedEvidencePackage> stored = ArgumentCaptor.forClass(SealedEvidencePackage.class);
        verify(repository, times(1)).save(stored.capture());
        assertThat(stored.getValue().getCorrelationId()).isEqualTo("req-blocked");
    }

    @Test
    @DisplayName("Duplicate insert race is absorbed")
    void duplicateInsertRaceIsAbsorbed() {
        SecurityEvent event = event("req-104", "/api/orders");
        capture(event);
        traceStore.complete(event);
        when(repository.findByCorrelationId("req-104"))
                .thenReturn(Optional.empty())
                .thenReturn(Optional.of(SealedEvidencePackage.builder().packageId("other-node").build()));
        when(repository.save(any())).thenThrow(new DataIntegrityViolationException("duplicate"));
        SecurityEventContext context = decisionContext(event, "ALLOW");

        assertThat(handler.handle(context)).isTrue();
        captureExecutor.runAll();

        verify(repository).save(any());
        verify(repository).findByCorrelationId("req-104");
        assertThat(context.getProcessingStatus()).isNotEqualTo(SecurityEventContext.ProcessingStatus.FAILED);
    }

    @Test
    @DisplayName("Assembly failure never blocks enforcement")
    void assemblyFailureNeverBlocksEnforcement() {
        SealedEvidencePackageAssembler failingAssembler = mock(SealedEvidencePackageAssembler.class);
        when(failingAssembler.assemble(any())).thenThrow(new IllegalStateException("assembly failed"));
        SealedEvidenceCaptureHandler failingHandler =
                new SealedEvidenceCaptureHandler(failingAssembler, repository, Runnable::run, null);
        SecurityEventContext context = decisionContext(event("req-105", "/api/orders"), "ALLOW");

        assertThat(failingHandler.handle(context)).isTrue();

        verify(repository, never()).save(any());
        assertThat(context.getProcessingStatus()).isNotEqualTo(SecurityEventContext.ProcessingStatus.FAILED);
    }

    @Test
    @DisplayName("Rejected capture is dropped without touching storage and a later capture still seals")
    void rejectedCaptureIsDroppedWithoutTouchingStorageAndALaterCaptureStillSeals() {
        AtomicBoolean saturated = new AtomicBoolean(true);
        Executor executor = command -> {
            if (saturated.get()) {
                throw new RejectedExecutionException("saturated");
            }
            command.run();
        };
        SealedEvidenceCaptureHandler saturable =
                new SealedEvidenceCaptureHandler(assembler, repository, executor, null);
        SecurityEvent event = event("req-106", "/api/orders");
        capture(event);
        traceStore.complete(event);
        SecurityEventContext context = decisionContext(event, "ALLOW");

        assertThat(saturable.handle(context)).isTrue();
        verifyNoInteractions(repository);
        assertThat(context.getProcessingStatus()).isNotEqualTo(SecurityEventContext.ProcessingStatus.FAILED);
        assertThat(saturable.rejectedCaptures()).as("a decision the full queue left unsealed is counted").isEqualTo(1);

        saturated.set(false);
        assertThat(saturable.handle(context)).isTrue();
        verify(repository).save(any());
        assertThat(saturable.rejectedCaptures()).isEqualTo(1);
    }

    @Test
    @DisplayName("Handle error never marks the decision as failed")
    void handleErrorNeverMarksTheDecisionAsFailed() {
        SecurityEventContext context = decisionContext(event("req-107", "/api/orders"), "ALLOW");

        handler.handleError(context, new IllegalStateException("unexpected"));

        assertThat(context.getProcessingStatus()).isNotEqualTo(SecurityEventContext.ProcessingStatus.FAILED);
    }

    @Test
    @DisplayName("Stale processing owner does not store evidence")
    void staleProcessingOwnerDoesNotStoreEvidence() {
        SecurityContextDataStore dataStore = mock(SecurityContextDataStore.class);
        when(dataStore.isEventProcessingOwner("identity-108", "token-108")).thenReturn(false);
        SealedEvidenceCaptureHandler ownerAware =
                new SealedEvidenceCaptureHandler(assembler, repository, Runnable::run, dataStore);
        SecurityEvent event = event("req-108", "/api/orders");
        event.addMetadata(SecurityPlaneAgent.EVENT_PROCESSING_IDENTITY, "identity-108");
        event.addMetadata(SecurityPlaneAgent.EVENT_PROCESSING_OWNER_TOKEN, "token-108");
        capture(event);
        traceStore.complete(event);

        assertThat(ownerAware.handle(decisionContext(event, "ALLOW"))).isTrue();

        verifyNoInteractions(repository);
    }

    @Test
    @DisplayName("Can handle only successful authenticated protected decisions")
    void canHandleOnlySuccessfulAuthenticatedProtectedDecisions() {
        SecurityEvent anonymous = event("req-109", "/api/orders");
        anonymous.setUserId(null);
        SecurityEventContext failedResult = decisionContext(event("req-110", "/api/orders"), "ALLOW");
        ((ProcessingResult) failedResult.getMetadata().get("processingResult")).setSuccess(false);
        SecurityEventContext failedContext = decisionContext(event("req-111", "/api/orders"), "ALLOW");
        failedContext.markAsFailed("enforcement failed");
        SecurityEventContext withoutResult = new SecurityEventContext(event("req-112", "/api/orders"));

        assertThat(handler.canHandle(null)).isFalse();
        assertThat(handler.canHandle(decisionContext(anonymous, "ALLOW"))).isFalse();
        assertThat(handler.canHandle(failedResult)).isFalse();
        assertThat(handler.canHandle(failedContext)).isFalse();
        assertThat(handler.canHandle(withoutResult)).isFalse();
        assertThat(handler.canHandle(decisionContext(event("req-113", "/actuator/health"), "ALLOW"))).isFalse();
        assertThat(handler.canHandle(decisionContext(event("req-115", "/health"), "ALLOW"))).isFalse();
        assertThat(handler.canHandle(decisionContext(event("req-119", "/healthcare/records"), "ALLOW"))).isTrue();
        assertThat(handler.canHandle(decisionContext(event("req-120", "/actuator-report"), "ALLOW"))).isTrue();
        assertThat(handler.canHandle(decisionContext(event("req-114", "/api/orders"), "BLOCK"))).isTrue();
    }

    @Test
    @DisplayName("A protected decision is sealed whatever its path")
    void aProtectedDecisionIsSealedWhateverItsPath() {
        SecurityEvent streamedExport = event("req-115", "/api/projects/GB-500/exports/stream");
        streamedExport.getMetadata().put("protectableDeclared", true);
        SecurityEvent pathWithStream = event("req-116", "/api/reports/stream-summary");
        SecurityEvent eventStream = event("req-117", "/api/notifications/sse/subscribe");
        SecurityEvent protectedOnAnInfrastructurePath = event("req-118", "/actuator/custom-report");
        protectedOnAnInfrastructurePath.getMetadata().put("protectableDeclared", true);

        // A streamed export is a protected decision like any other export.
        assertThat(handler.canHandle(decisionContext(streamedExport, "ALLOW"))).isTrue();
        // Only infrastructure paths are skipped; a path that merely contains "stream" is not one.
        assertThat(handler.canHandle(decisionContext(pathWithStream, "ALLOW"))).isTrue();
        assertThat(handler.canHandle(decisionContext(eventStream, "ALLOW"))).isFalse();
        assertThat(handler.canHandle(decisionContext(protectedOnAnInfrastructurePath, "ALLOW"))).isTrue();
    }

    private SecurityEvent event(String requestId, String requestPath) {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("evt-" + requestId)
                .userId("alice")
                .sourceIp("192.168.1.100")
                .sessionId("session-1")
                .userAgent("JUnit")
                .build();
        Map<String, Object> metadata = new HashMap<>();
        metadata.put("requestId", requestId);
        metadata.put("requestPath", requestPath);
        metadata.put("httpMethod", "GET");
        event.setMetadata(metadata);
        return event;
    }

    private SecurityEventContext decisionContext(SecurityEvent event, String action) {
        SecurityEventContext context = new SecurityEventContext(event);
        ProcessingResult result = ProcessingResult.builder().success(true).build();
        result.setAction(action);
        context.addMetadata("processingResult", result);
        return context;
    }

    private void capture(SecurityEvent event) {
        PromptGenerationResult promptResult = mock(PromptGenerationResult.class);
        when(promptResult.getSystemPrompt()).thenReturn("system prompt");
        when(promptResult.getUserPrompt()).thenReturn("user prompt");
        when(promptResult.getRawSystemPrompt()).thenReturn("raw system");
        when(promptResult.getRawUserPrompt()).thenReturn("raw user");
        when(promptResult.getMetadata()).thenReturn(Map.of("promptVersion", "v1"));
        SecurityDecisionContext context = mock(SecurityDecisionContext.class);
        when(context.getSecurityEvent()).thenReturn(event);
        when(context.getRelatedDocuments()).thenReturn(List.of());
        traceStore.capture(context, promptResult);
    }

    private static final class QueuedExecutor implements Executor {

        private final List<Runnable> tasks = new ArrayList<>();

        @Override
        public void execute(Runnable command) {
            tasks.add(command);
        }

        void runAll() {
            List<Runnable> pending = new ArrayList<>(tasks);
            tasks.clear();
            pending.forEach(Runnable::run);
        }
    }
}
