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
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.agent.AgentDecisionFlights;
import io.contexa.contexacore.autonomous.context.collector.ContextObservationRecorder;
import io.contexa.contexacore.autonomous.context.collector.DefaultSessionNarrativeCollector;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.event.SecurityEventCollector;
import io.contexa.contexacore.autonomous.event.SecurityEventListener;
import io.contexa.contexacore.autonomous.event.listener.InMemorySecurityEventCollector;
import io.contexa.contexacore.autonomous.service.impl.SecurityMonitoringService;
import io.contexa.contexacore.autonomous.store.InMemorySecurityContextDataStore;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.std.llm.gate.CallKind;
import io.contexa.contexacore.std.llm.gate.GatedEmbeddingModel;
import io.contexa.contexacore.std.llm.gate.ModelServer;
import io.contexa.contexacore.std.llm.gate.ModelServerBusyException;
import io.contexa.contexacore.std.llm.gate.ModelServerGate;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.ai.embedding.EmbeddingModel;
import org.springframework.ai.embedding.EmbeddingRequest;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Regression tests for async safety, bottleneck prevention, and zero-data-loss optimizations.
 */
class AsyncSafetyAndBottleneckRegressionTest {

    @Test
    @DisplayName("GatedEmbeddingModel serves precomputed query vectors without invoking delegate or gate")
    void gatedEmbeddingModelServesPrecomputedVectorWithoutDelegateCall() {
        EmbeddingModel delegate = mock(EmbeddingModel.class);
        GatedEmbeddingModel gated = new GatedEmbeddingModel(delegate, null);
        float[] vector = new float[]{0.25f, 0.5f, 0.75f};

        try (GatedEmbeddingModel.PrecomputedScope ignored = GatedEmbeddingModel.withPrecomputed("hello", vector)) {
            assertThat(gated.embed("hello")).isSameAs(vector);
            assertThat(gated.embed(List.of("hello"))).containsExactly(vector);
            assertThat(gated.call(new EmbeddingRequest(List.of("hello"), null)).getResult().getOutput())
                    .isSameAs(vector);
            assertThat(gated.embedForResponse(List.of("hello")).getResult().getOutput())
                    .isSameAs(vector);
        }

        verify(delegate, never()).embed(anyString());
        verify(delegate, never()).embed(any(List.class));
        verify(delegate, never()).call(any(EmbeddingRequest.class));
        verify(delegate, never()).embedForResponse(any());

        when(delegate.embed("hello")).thenReturn(new float[]{1.0f});
        assertThat(gated.embed("hello")).containsExactly(1.0f);
    }

    @Test
    @DisplayName("DefaultSessionNarrativeCollector.stageForCommitOnly persists identical session data without historical reads")
    void stageForCommitOnlyPersistsIdenticalSessionDataWithoutHistoricalReads() {
        InMemorySecurityContextDataStore storeCollect = new InMemorySecurityContextDataStore();
        InMemorySecurityContextDataStore storeLightRaw = new InMemorySecurityContextDataStore();
        SecurityContextDataStore storeLight = spy(storeLightRaw);

        ContextObservationRecorder recorderCollect = new ContextObservationRecorder(storeCollect);
        ContextObservationRecorder recorderLight = new ContextObservationRecorder(storeLight);
        DefaultSessionNarrativeCollector collectPath = new DefaultSessionNarrativeCollector(storeCollect, recorderCollect);
        DefaultSessionNarrativeCollector lightPath = new DefaultSessionNarrativeCollector(storeLight, recorderLight);

        Instant t1 = Instant.parse("2026-12-09T00:00:00Z");
        Instant t2 = Instant.parse("2026-12-09T00:00:05Z");

        SecurityEvent e1a = sampleEvent("req-1", "sess-a", t1, "/api/orders/1");
        SecurityEvent e2a = sampleEvent("req-2", "sess-a", t2, "/api/orders/2");
        SecurityEvent e1b = sampleEvent("req-1", "sess-a", t1, "/api/orders/1");
        SecurityEvent e2b = sampleEvent("req-2", "sess-a", t2, "/api/orders/2");

        collectPath.collect(e1a);
        recorderCollect.commit(e1a, ZeroTrustAction.ALLOW.name(), true);
        collectPath.collect(e2a);
        recorderCollect.commit(e2a, ZeroTrustAction.ALLOW.name(), true);

        lightPath.stageForCommitOnly(e1b);
        recorderLight.commit(e1b, ZeroTrustAction.ALLOW.name(), true);
        lightPath.stageForCommitOnly(e2b);
        recorderLight.commit(e2b, ZeroTrustAction.ALLOW.name(), true);

        assertThat(storeLightRaw.getSessionStartedAt("sess-a")).isEqualTo(storeCollect.getSessionStartedAt("sess-a"));
        assertThat(storeLightRaw.getSessionLastRequestTime("sess-a")).isEqualTo(storeCollect.getSessionLastRequestTime("sess-a"));
        assertThat(storeLightRaw.getSessionPreviousPath("sess-a")).isEqualTo(storeCollect.getSessionPreviousPath("sess-a"));
        assertThat(storeLightRaw.getSessionFirstClient("sess-a")).isEqualTo(storeCollect.getSessionFirstClient("sess-a"));
        assertThat(storeLightRaw.getRecentSessionNarrativeActionFamilies("sess-a", 10))
                .isEqualTo(storeCollect.getRecentSessionNarrativeActionFamilies("sess-a", 10));
        assertThat(storeLightRaw.getRecentSessionProtectableAccesses("sess-a", 10))
                .isEqualTo(storeCollect.getRecentSessionProtectableAccesses("sess-a", 10));
        assertThat(storeLightRaw.getRecentSessionRequestIntervals("sess-a", 10))
                .isEqualTo(storeCollect.getRecentSessionRequestIntervals("sess-a", 10));
        assertThat(storeLightRaw.getRecentSessionDecisions("sess-a", 10))
                .isEqualTo(storeCollect.getRecentSessionDecisions("sess-a", 10));

        verify(storeLight, never()).getRecentSessionNarrativeActionFamilies(anyString(), anyInt());
        verify(storeLight, never()).getRecentSessionProtectableAccesses(anyString(), anyInt());
        verify(storeLight, never()).getRecentSessionRequestIntervals(anyString(), anyInt());
        verify(storeLight, never()).getRecentSessionDecisions(anyString(), anyInt());
        verify(storeLight, never()).getUserSessions(anyString());
    }

    @Test
    @DisplayName("AgentDecisionFlights caps concurrent followers per flight and returns BUSY for overflow")
    void agentDecisionFlightsCapsFollowersPerFlight() throws Exception {
        AgentDecisionFlights flights = new AgentDecisionFlights(
                new AgentDecisionFlights.Settings(true, 2, 20, Duration.ofSeconds(10), 0, Set.of()),
                null, null, 3);
        CountDownLatch leaderEntered = new CountDownLatch(1);
        CountDownLatch releaseLeader = new CountDownLatch(1);
        AtomicInteger analyses = new AtomicInteger();

        AgentDecisionFlights.Ground ground = new AgentDecisionFlights.Ground() {
            private volatile boolean allowed;

            @Override
            public ZeroTrustAction restriction(AgentDecisionFlights.Request request) {
                return null;
            }

            @Override
            public boolean covered(AgentDecisionFlights.Request request) {
                return allowed;
            }

            @Override
            public boolean coveredJoined(AgentDecisionFlights.Request request) {
                return allowed;
            }

            @Override
            public boolean decisionLanded(AgentDecisionFlights.Request request) {
                return allowed;
            }

            @Override
            public void allowed(AgentDecisionFlights.Request leader) {
                allowed = true;
            }
        };

        AgentDecisionFlights.Request req = new AgentDecisionFlights.Request(
                "alice::agent::bot", "ctx-1", ActionFamily.READ, "/api/export", true, false, true);

        ExecutorService pool = Executors.newFixedThreadPool(10);
        try {
            Future<AgentDecisionFlights.Result<String>> leader = pool.submit(() ->
                    flights.execute(req, ground, () -> {
                        analyses.incrementAndGet();
                        leaderEntered.countDown();
                        releaseLeader.await(5, TimeUnit.SECONDS);
                        ground.allowed(req);
                        return "ALLOW";
                    }));
            assertThat(leaderEntered.await(2, TimeUnit.SECONDS)).isTrue();

            List<Future<AgentDecisionFlights.Result<String>>> burst = new ArrayList<>();
            for (int i = 0; i < 9; i++) {
                burst.add(pool.submit(() -> flights.execute(req, ground, () -> "UNEXPECTED")));
            }

            // Wait briefly for all 9 requests to either join (up to 3) or fast-fail BUSY (6)
            Thread.sleep(150L);
            releaseLeader.countDown();

            assertThat(leader.get(5, TimeUnit.SECONDS).kind()).isEqualTo(AgentDecisionFlights.Kind.LED);
            int busy = 0;
            int covered = 0;
            for (Future<AgentDecisionFlights.Result<String>> f : burst) {
                AgentDecisionFlights.Result<String> r = f.get(5, TimeUnit.SECONDS);
                if (r.kind() == AgentDecisionFlights.Kind.BUSY) {
                    busy++;
                } else if (r.kind() == AgentDecisionFlights.Kind.COVERED) {
                    covered++;
                }
            }
            assertThat(analyses.get()).isEqualTo(1);
            assertThat(busy).isEqualTo(6);
            assertThat(covered).isEqualTo(3);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("ModelServerGate does not let a pre-backoff in-flight call clear halfOpenRequired")
    void modelServerGateBackOffEpochProtectsHalfOpenProbe() throws Exception {
        ModelServer server = new ModelServer("anthropic", "api.anthropic.com", false);
        ModelServerGate gate = new ModelServerGate(server, 4, false, Duration.ofMillis(120));

        ModelServerGate.Permit preBackoff = gate.enter(CallKind.CHAT, "claude", 1_000L);
        ModelServerGate.Permit overloaded = gate.enter(CallKind.CHAT, "claude", 1_000L);

        // Overloaded call triggers backOff (increments backOffEpoch and sets halfOpenRequired=true)
        overloaded.overloaded();
        overloaded.close();

        // Pre-backoff call finishes normally AFTER backOff() — must NOT reset halfOpenRequired
        preBackoff.close();

        // After backoff window expires, exactly one half-open probe enters; a second caller must be blocked while probe runs
        ModelServerGate.Permit probe = gate.enter(CallKind.CHAT, "claude", 2_000L);
        try {
            assertThatThrownBy(() -> gate.enter(CallKind.CHAT, "claude", 80L))
                    .isInstanceOf(ModelServerBusyException.class);
        } finally {
            probe.close();
        }
    }

    @Test
    @DisplayName("SecurityMonitoringService drops non-blocking on saturated standalone queue and prevents retry starvation")
    void securityMonitoringServiceNonBlockingStandaloneAndFairBatching() throws Exception {
        // 1. Standalone InMemorySecurityEventCollector fails fast (0ms) instead of blocking HTTP threads
        InMemorySecurityEventCollector standaloneCollector = new InMemorySecurityEventCollector();
        SecurityPlaneProperties props = new SecurityPlaneProperties();
        props.getMonitor().setQueueSize(1);
        props.getMonitor().setBatchSize(1);
        props.getMonitor().setFlushIntervalMs(20);
        props.getMonitor().setEnqueueTimeoutMs(5_000L);

        SecurityMonitoringService standaloneService = new SecurityMonitoringService(standaloneCollector, props);
        standaloneService.initialize();
        try {
            standaloneCollector.dispatchEvent(SecurityEvent.builder().eventId("s-1").userId("u1").build());
            long startNs = System.nanoTime();
            standaloneCollector.dispatchEvent(SecurityEvent.builder().eventId("s-2-overflow").userId("u2").build());
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNs);
            assertThat(elapsedMs).isLessThan(200L);
            assertThat(standaloneService.droppedOnFullCount()).isEqualTo(1L);
        } finally {
            standaloneService.shutdown();
        }

        // 2. Fair batching reserves slots for fresh eventQueue items even under heavy retryDeque backlog
        SecurityEventCollector mockCollector = mock(SecurityEventCollector.class);
        SecurityPlaneProperties fairProps = new SecurityPlaneProperties();
        fairProps.getMonitor().setQueueSize(32);
        fairProps.getMonitor().setBatchSize(4);
        fairProps.getMonitor().setFlushIntervalMs(20);

        SecurityMonitoringService fairService = new SecurityMonitoringService(mockCollector, fairProps);
        fairService.initialize();
        try {
            ArgumentCaptor<SecurityEventListener> captor = ArgumentCaptor.forClass(SecurityEventListener.class);
            verify(mockCollector).registerListener(captor.capture());
            for (int i = 0; i < 6; i++) {
                fairService.deferEvent(SecurityEvent.builder().eventId("retry-" + i).userId("u").build(), "retry");
            }
            captor.getValue().onSecurityEvent(SecurityEvent.builder().eventId("fresh-1").userId("u").build());
            captor.getValue().onSecurityEvent(SecurityEvent.builder().eventId("fresh-2").userId("u").build());

            CountDownLatch firstBatchDone = new CountDownLatch(1);
            List<String> firstBatchIds = new CopyOnWriteArrayList<>();
            fairService.setBatchProcessor(batch -> {
                if (firstBatchIds.isEmpty()) {
                    batch.forEach(ev -> firstBatchIds.add(ev.getEventId()));
                    firstBatchDone.countDown();
                }
            });
            assertThat(firstBatchDone.await(2, TimeUnit.SECONDS)).isTrue();
            assertThat(firstBatchIds).hasSize(4);
            assertThat(firstBatchIds).contains("fresh-1", "fresh-2");
        } finally {
            fairService.shutdown();
        }
    }

    @Test
    @DisplayName("ZeroTrustUserKey ASCII fast-path matches Unicode NFKC normalization")
    void zeroTrustUserKeyAsciiFastPathMatchesUnicodeNormalization() {
        assertThat(ZeroTrustUserKey.of("s2016002")).isEqualTo("s2016002");
        assertThat(ZeroTrustUserKey.of("S2016002")).isEqualTo("s2016002");
        assertThat(ZeroTrustUserKey.of("  S2016002  ")).isEqualTo("s2016002");
        assertThat(ZeroTrustUserKey.of("Ｓ２０１６００２")).isEqualTo("s2016002");
        assertThat(ZeroTrustUserKey.of("alice::agent::report-bot")).isEqualTo("alice::agent::report-bot");
    }

    private static SecurityEvent sampleEvent(String requestId, String sessionId, Instant timestamp, String path) {
        SecurityEvent event = SecurityEvent.builder()
                .eventId(requestId)
                .userId("alice")
                .sessionId(sessionId)
                .sourceIp("10.0.0.15")
                .userAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0")
                .timestamp(timestamp)
                .build();
        event.addMetadata("requestId", requestId);
        event.addMetadata("httpMethod", "GET");
        event.addMetadata("requestPath", path);
        event.addMetadata("isProtectable", true);
        event.addMetadata("granted", true);
        return event;
    }
}
