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

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacommon.store.ApplicationNamespace;
import io.contexa.contexacommon.store.ContexaStores;
import io.contexa.contexacore.SecurityEventContext;
import io.contexa.contexacore.autonomous.agent.AgentCallGuardStore;
import io.contexa.contexacore.autonomous.agent.AgentContainmentService;
import io.contexa.contexacore.autonomous.agent.AgentDecisionFlights;
import io.contexa.contexacore.autonomous.agent.AgentDecisionFlightsStore;
import io.contexa.contexacore.autonomous.agent.AgentRegistrationRequest;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentRegistry;
import io.contexa.contexacore.autonomous.agent.RedisAgentCallGuardStore;
import io.contexa.contexacore.autonomous.agent.RedisAgentDecisionFlightsStore;
import io.contexa.contexacore.autonomous.event.SecurityEventPublisher;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustEventCategory;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustSpringEvent;
import io.contexa.contexacore.autonomous.event.listener.ZeroTrustEventListener;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.autonomous.execution.ZeroTrustAccessDeniedException;
import io.contexa.contexacore.autonomous.processor.ProcessingResult;
import io.contexa.contexacore.autonomous.repository.ShadowAwareActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRedisRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.service.IBlockedUserRecorder;
import io.contexa.contexacore.autonomous.service.RedisChangedContextCoordinationStore;
import io.contexa.contexacore.autonomous.service.RestrictionRestorer;
import io.contexa.contexacore.autonomous.service.SynchronousProtectableDecisionService;
import io.contexa.contexacore.autonomous.store.RedisSecurityContextDataStore;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.utils.RedisQueryReferenceKeySynchronizer;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import io.contexa.contexacore.autonomous.utils.ZeroTrustRedisKeys;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import org.aopalliance.intercept.MethodInvocation;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.SessionCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.serializer.StringRedisSerializer;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Phase 2 regression suite covering B-02, B-03, B-04, B-05, B-06, B-07, B-09, and B-12 against real Redis
 * (when reachable on CONTEXA_TEST_REDIS_HOST/PORT or 127.0.0.1:56379) plus deterministic unit checks.
 */
class Phase2CoreAndDistributedRegressionTest {

    private static final String TEST_NAMESPACE = "p2reg-" + UUID.randomUUID().toString().substring(0, 8);
    private static LettuceConnectionFactory connectionFactory;
    private static StringRedisTemplate stringRedisTemplate;
    private static RedisTemplate<String, Object> objectRedisTemplate;
    private static boolean redisAvailable;

    @BeforeAll
    static void connectRedisIfAvailable() {
        String host = System.getenv("CONTEXA_TEST_REDIS_HOST");
        String portRaw = System.getenv("CONTEXA_TEST_REDIS_PORT");
        if (host == null || host.isBlank() || portRaw == null || portRaw.isBlank()) {
            redisAvailable = false;
            return;
        }
        int port = Integer.parseInt(portRaw.trim());
        try {
            RedisStandaloneConfiguration cfg = new RedisStandaloneConfiguration(host, port);
            connectionFactory = new LettuceConnectionFactory(cfg);
            connectionFactory.afterPropertiesSet();
            try (var conn = connectionFactory.getConnection()) {
                String pong = conn.ping();
                redisAvailable = "PONG".equalsIgnoreCase(pong);
            }
            if (redisAvailable) {
                stringRedisTemplate = new StringRedisTemplate(connectionFactory);
                stringRedisTemplate.afterPropertiesSet();
                objectRedisTemplate = new RedisTemplate<>();
                objectRedisTemplate.setConnectionFactory(connectionFactory);
                StringRedisSerializer str = new StringRedisSerializer();
                objectRedisTemplate.setKeySerializer(str);
                objectRedisTemplate.setValueSerializer(str);
                objectRedisTemplate.setHashKeySerializer(str);
                objectRedisTemplate.setHashValueSerializer(str);
                objectRedisTemplate.afterPropertiesSet();
            }
        } catch (RuntimeException ignored) {
            redisAvailable = false;
        }
    }

    @AfterAll
    static void cleanupRedis() {
        if (redisAvailable && stringRedisTemplate != null) {
            try {
                Set<String> keys = stringRedisTemplate.keys("ctxa:" + TEST_NAMESPACE + ":*");
                if (keys != null && !keys.isEmpty()) {
                    stringRedisTemplate.delete(keys);
                }
            } catch (RuntimeException ignored) {
                // Best-effort cleanup for ephemeral namespace keys.
            }
        }
        if (connectionFactory != null) {
            connectionFactory.destroy();
        }
    }

    @AfterEach
    void resetRequestContext() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    @DisplayName("B-02: RedisChangedContextCoordinationStore shares askedAbout, unanswered, and limit place across nodes")
    void b02DistributedChangedContextCoordinationAcrossNodes() {
        assumeTrue(redisAvailable, "Local Redis not reachable");
        try (ApplicationNamespace.Scope scope = ApplicationNamespace.using(TEST_NAMESPACE)) {
            RedisChangedContextCoordinationStore nodeA = new RedisChangedContextCoordinationStore(stringRedisTemplate);
            RedisChangedContextCoordinationStore nodeB = new RedisChangedContextCoordinationStore(stringRedisTemplate);
            String question = "user-b02\u0000ctx-changed-1";

            assertThat(nodeA.claimAskedAbout(question, Duration.ofSeconds(60))).isTrue();
            assertThat(nodeB.claimAskedAbout(question, Duration.ofSeconds(60))).isFalse();

            assertThat(nodeB.isUnanswered(question)).isFalse();
            nodeA.markUnanswered(question, Duration.ofSeconds(60));
            assertThat(nodeB.isUnanswered(question)).isTrue();

            AtomicInteger slotTakes = new AtomicInteger();
            boolean first = nodeA.resolveLimitPlace(question, "prev@t1", Duration.ofMinutes(2), () -> {
                slotTakes.incrementAndGet();
                return true;
            });
            boolean second = nodeB.resolveLimitPlace(question, "prev@t1", Duration.ofMinutes(2), () -> {
                slotTakes.incrementAndGet();
                return false;
            });
            assertThat(first).isTrue();
            assertThat(second).isTrue();
            assertThat(slotTakes.get()).isEqualTo(1);
        }
    }

    @Test
    @DisplayName("B-03: Cold replica during Redis outage enforces DB active CHALLENGE/ESCALATE instead of Fail-Open")
    void b03ColdReplicaPreventsChallengeFailOpenDuringRedisOutage() {
        @SuppressWarnings("unchecked")
        RedisTemplate<String, Object> failingObj = mock(RedisTemplate.class);
        StringRedisTemplate failingStr = mock(StringRedisTemplate.class);
        when(failingStr.execute(any(), any(), any(), any(), any(Object[].class)))
                .thenThrow(new RedisConnectionFailureException("simulated outage"));
        when(failingStr.opsForValue()).thenThrow(new RedisConnectionFailureException("simulated outage"));

        ZeroTrustActionRedisRepository coldReplica = new ZeroTrustActionRedisRepository(failingObj, failingStr);
        coldReplica.setBlockRecord(userId -> false);
        coldReplica.setActiveRestrictionRecord(userId ->
                "challenged-user".equals(userId) ? ZeroTrustAction.CHALLENGE
                        : "escalated-user".equals(userId) ? ZeroTrustAction.ESCALATE
                        : null);

        assertThat(coldReplica.getCurrentAction("challenged-user", "ctx-1")).isEqualTo(ZeroTrustAction.CHALLENGE);
        assertThat(coldReplica.getCurrentAction("escalated-user", "ctx-1")).isEqualTo(ZeroTrustAction.ESCALATE);
        assertThat(coldReplica.getCurrentAction("clean-user", "ctx-1")).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
    }

    @Test
    @DisplayName("B-04: RedisQueryReferenceKeySynchronizer re-seeds and converges across nodes after Redis key flush")
    void b04QueryReferenceKeySynchronizerConvergesAfterFlush() {
        assumeTrue(redisAvailable, "Local Redis not reachable");
        try (ApplicationNamespace.Scope scope = ApplicationNamespace.using(TEST_NAMESPACE)) {
            stringRedisTemplate.delete(ZeroTrustRedisKeys.queryReferenceKey());
            ContexaStores stores = new ContexaStores();

            RedisQueryReferenceKeySynchronizer nodeA = new RedisQueryReferenceKeySynchronizer(stringRedisTemplate);
            nodeA.setContexaStores(stores);
            assertThat(nodeA.synchronize()).isTrue();
            String refBeforeFlush = RequestFactRedaction.queryReference("docId=DWG-100&size=5");
            String storedBeforeFlush = stringRedisTemplate.opsForValue().get(ZeroTrustRedisKeys.queryReferenceKey());
            assertThat(storedBeforeFlush).hasSize(64);

            // Simulate Redis flush wiping the key
            stringRedisTemplate.delete(ZeroTrustRedisKeys.queryReferenceKey());
            assertThat(stringRedisTemplate.opsForValue().get(ZeroTrustRedisKeys.queryReferenceKey())).isNull();

            // Trigger resynchronization on nodeA; it must re-seed its synced key
            assertThat(nodeA.resynchronize()).isTrue();
            assertThat(stringRedisTemplate.opsForValue().get(ZeroTrustRedisKeys.queryReferenceKey()))
                    .isEqualTo(storedBeforeFlush);
            assertThat(RequestFactRedaction.queryReference("docId=DWG-100&size=5")).isEqualTo(refBeforeFlush);
        }
    }

    @Test
    @DisplayName("B-05: RedisAgentCallGuardStore does not append excess 429 requests into ZSET and returns accurate retryAfter")
    void b05CallGuardDoesNotGrowZsetPastLimitOn429() {
        assumeTrue(redisAvailable, "Local Redis not reachable");
        try (ApplicationNamespace.Scope scope = ApplicationNamespace.using(TEST_NAMESPACE)) {
            RedisAgentCallGuardStore store = new RedisAgentCallGuardStore(stringRedisTemplate);
            String key = "agent-b05-" + UUID.randomUUID();
            Instant now = Instant.now();

            for (int i = 1; i <= 5; i++) {
                AgentCallGuardStore.CallCount count = store.recordCall(key, 5, now.plusMillis(i * 10L));
                assertThat(count.count()).isEqualTo(i);
                assertThat(count.retryAfterSeconds()).isZero();
            }
            for (int i = 1; i <= 10; i++) {
                AgentCallGuardStore.CallCount rejected = store.recordCall(key, 5, now.plusMillis(1000L + i * 10L));
                assertThat(rejected.count()).isEqualTo(6);
                assertThat(rejected.retryAfterSeconds()).isBetween(1L, 61L);
            }
            Long zcard = stringRedisTemplate.opsForZSet().zCard(ZeroTrustRedisKeys.agentCallGuardCalls(key));
            assertThat(zcard).isEqualTo(5L);
        }
    }

    @Test
    @DisplayName("B-06: RedisAgentDecisionFlightsStore preserves longer TTL and promotes missing background flight to LEAD")
    void b06FlightsStoreTtlProtectionAndTryPassLeadPromotion() {
        assumeTrue(redisAvailable, "Local Redis not reachable");
        try (ApplicationNamespace.Scope scope = ApplicationNamespace.using(TEST_NAMESPACE)) {
            RedisAgentDecisionFlightsStore store = new RedisAgentDecisionFlightsStore(stringRedisTemplate);
            String subject = "user::agent::b06-" + UUID.randomUUID();
            long now = System.currentTimeMillis();

            // 1) Long lease flight followed by short lease flight must NOT shorten activeKey TTL
            AgentDecisionFlightsStore.AcquireResult longFlight = store.acquireOrJoin(
                    subject, "flight-long", true, "/res/1", 3, 20, 256, "t1", now, 300_000L, now + 60_000L);
            assertThat(longFlight.outcome()).isEqualTo(AgentDecisionFlightsStore.AcquireOutcome.LEAD);
            AgentDecisionFlightsStore.AcquireResult shortFlight = store.acquireOrJoin(
                    subject, "flight-short", false, "/res/2", 3, 20, 256, "t2", now, 5_000L, now + 60_000L);
            assertThat(shortFlight.outcome()).isEqualTo(AgentDecisionFlightsStore.AcquireOutcome.LEAD);

            Long pttl = stringRedisTemplate.getExpire(ZeroTrustRedisKeys.agentFlightsActive(subject), TimeUnit.MILLISECONDS);
            assertThat(pttl).isNotNull().isGreaterThan(250_000L);

            store.endFlight(subject, "flight-long", longFlight.token(), null, 0L);
            store.endFlight(subject, "flight-short", shortFlight.token(), null, 0L);

            // 2) TRY_PASS_SCRIPT promotes to LEAD when passes > 1 and prior background flight expired/cleared
            String passSubject = "user::agent::b06pass-" + UUID.randomUUID();
            AgentDecisionFlights.Pass firstPass = store.tryPass(passSubject, "bg-flight", "/read/1",
                    3, 3, 60_000L, now, 30_000L);
            assertThat(firstPass).isEqualTo(AgentDecisionFlights.Pass.LEAD);

            // Remove active background flight directly to simulate expiration/eviction while passes=1 remains
            stringRedisTemplate.opsForHash().delete(ZeroTrustRedisKeys.agentFlightsActive(passSubject), "bg-flight");
            AgentDecisionFlights.Pass secondPass = store.tryPass(passSubject, "bg-flight", "/read/1",
                    3, 3, 60_000L, now + 1000L, 30_000L);
            assertThat(secondPass).isEqualTo(AgentDecisionFlights.Pass.LEAD);

            // 3) TRY_PASS_SCRIPT returns NONE without consuming pass budget when maxInFlight is already full
            String fullSubject = "user::agent::b06full-" + UUID.randomUUID();
            AgentDecisionFlightsStore.AcquireResult occupied = store.acquireOrJoin(
                    fullSubject, "other-flight", false, "/read/other", 1, 10, 10, "t-full",
                    now, 30_000L, now + 30_000L);
            assertThat(occupied.outcome()).isEqualTo(AgentDecisionFlightsStore.AcquireOutcome.LEAD);
            AgentDecisionFlights.Pass blockedPass = store.tryPass(fullSubject, "new-bg-flight", "/read/new",
                    3, 1, 60_000L, now + 100L, 30_000L);
            assertThat(blockedPass).isEqualTo(AgentDecisionFlights.Pass.NONE);
            Object passesCount = stringRedisTemplate.opsForHash().get(
                    ZeroTrustRedisKeys.agentFlightsPasses(fullSubject), "count");
            assertThat(passesCount).isNull();
        }
    }

    @Test
    @DisplayName("B-06: Remote leader flight failure translates to HTTP 429 ZERO_TRUST_ANALYSIS_BUSY instead of HTTP 500")
    void b06RemoteLeaderFailureTranslatesTo429InsteadOf500() {
        ZeroTrustEventPublisher publisher = mock(ZeroTrustEventPublisher.class);
        ZeroTrustEventListener listener = mock(ZeroTrustEventListener.class);
        SecurityPlaneAgent agent = mock(SecurityPlaneAgent.class);
        ZeroTrustActionRepository repo = mock(ZeroTrustActionRepository.class);
        AgentDecisionFlightsStore flightsStore = mock(AgentDecisionFlightsStore.class);

        when(repo.getCurrentAction(anyString(), anyString())).thenReturn(ZeroTrustAction.PENDING_ANALYSIS);
        when(listener.generateAuthorizationContextBindingHash(any())).thenReturn("ctx-agent");
        when(listener.shouldPublishSynchronousAuthorizationEvent(any())).thenReturn(true);
        when(flightsStore.acquireOrJoin(anyString(), anyString(), anyBoolean(), any(), anyInt(), anyInt(), anyInt(),
                anyString(), anyLong(), anyLong(), anyLong()))
                .thenReturn(new AgentDecisionFlightsStore.AcquireResult(
                        AgentDecisionFlightsStore.AcquireOutcome.FOLLOW, "remote-tok", false,
                        System.currentTimeMillis(), "/api/doc"));
        when(flightsStore.inspectFlight(anyString(), anyString(), anyString(), anyLong()))
                .thenReturn(new AgentDecisionFlightsStore.FlightStatus(
                        AgentDecisionFlightsStore.FlightStatusKind.FAILED, "LLM timeout on node-2"));

        AgentDecisionFlights flights = new AgentDecisionFlights(
                AgentDecisionFlights.Settings.defaults(), flightsStore);
        SynchronousProtectableDecisionService service = new SynchronousProtectableDecisionService(
                publisher, listener, agent, repo);
        service.setAgentDecisionFlights(flights);

        Map<String, Object> payload = new HashMap<>();
        payload.put("executionSubjectKind", "DELEGATED_AGENT");
        payload.put("agentId", "SVC_AGT_B06");
        payload.put("protectableSync", true);
        ZeroTrustSpringEvent event = ZeroTrustSpringEvent.builder()
                .category(ZeroTrustEventCategory.AUTHORIZATION)
                .eventType(ZeroTrustSpringEvent.TYPE_AUTHORIZATION_METHOD)
                .userId("S2020010")
                .resource("/api/doc")
                .payload(payload)
                .build();

        assertThatThrownBy(() -> service.analyze(event))
                .isInstanceOf(ZeroTrustAccessDeniedException.class)
                .satisfies(ex -> {
                    ZeroTrustAccessDeniedException denied = (ZeroTrustAccessDeniedException) ex;
                    assertThat(denied.getHttpStatus()).isEqualTo(429);
                    assertThat(denied.getErrorCode()).isEqualTo("ZERO_TRUST_ANALYSIS_BUSY");
                    assertThat(denied.getBusyRetryAfterSeconds()).isPositive();
                });
    }

    @Test
    @DisplayName("B-07 & P0-2 (Real Redis + ShadowAware wrapper): Agent report isolates delegator, WAIT proceeds on ALLOW, and concurrent BLOCK is never bypassed")
    void b07RealRedisAgentReportIsolatesDelegatorAndChangedContextWaitReflectsBlock() throws Exception {
        assumeTrue(redisAvailable, "Local Redis not reachable");
        try (ApplicationNamespace.Scope scope = ApplicationNamespace.using(TEST_NAMESPACE)) {
            ZeroTrustActionRedisRepository rawRepo = new ZeroTrustActionRedisRepository(
                    objectRedisTemplate, stringRedisTemplate);
            ZeroTrustActionRepository wrappedRepo = ShadowAwareActionRepository.whenNotEnforcing(rawRepo, () -> true);

            String ownerId = "S2020010-" + UUID.randomUUID().toString().substring(0, 6);
            String agentId = "SVC_AGT_EXP01";
            DelegationStamp delegation = new DelegationStamp(ownerId, agentId, true,
                    "obj-1", "OBJ_EXP", "Export work", List.of("READ", "EXPORT"), List.of("/plm/**"),
                    false, false, false, Instant.now().plusSeconds(3600), Map.of("delegationId", "del-b07"));
            ZeroTrustSubject agentSubject = ZeroTrustSubject.of(ownerId, delegation, null, null);

            // Establish owner ALLOW in ctx-owner-1, then owner reports their agent -> agent BLOCKED, owner untouched
            assertThat(rawRepo.saveFinalAction(ownerId, ZeroTrustAction.ALLOW, Map.of(
                    "observationId", "obs-owner-1", "processingGeneration", "1",
                    "contextBindingHash", "ctx-owner-1"))).isTrue();
            AgentContainmentService containment = new AgentContainmentService(wrappedRepo, null, null, null, null, null);
            List<String> steps = containment.onReport(agentSubject, ownerId, "suspicious export", "corr-b07");
            assertThat(steps).contains("AGENT_BLOCKED");
            assertThat(wrappedRepo.getCurrentAction(agentSubject.storageKey(), "ctx-agent")).isEqualTo(ZeroTrustAction.BLOCK);

            ZeroTrustEventPublisher publisher = mock(ZeroTrustEventPublisher.class);
            ZeroTrustEventListener listener = new ZeroTrustEventListener(
                    mock(SecurityEventPublisher.class), wrappedRepo, new SecurityZeroTrustProperties());
            SecurityPlaneAgent planeAgent = mock(SecurityPlaneAgent.class);
            MethodInvocation mi = mock(MethodInvocation.class);
            Authentication ownerAuth = new UsernamePasswordAuthenticationToken(ownerId, "N/A");

            AtomicReference<String> activeContext = new AtomicReference<>("ctx-owner-1");
            when(publisher.buildMethodAuthorizationEvent(mi, ownerAuth, true, null)).thenAnswer(inv -> {
                Map<String, Object> payload = new HashMap<>();
                payload.put("executionSubjectKind", "HUMAN_USER");
                payload.put("resourceSensitivity", "RESTRICTED");
                payload.put("resourceImportance", "SENSITIVE");
                payload.put("contextBindingHash", activeContext.get());
                return ZeroTrustSpringEvent.builder()
                        .category(ZeroTrustEventCategory.AUTHORIZATION)
                        .eventType(ZeroTrustSpringEvent.TYPE_AUTHORIZATION_METHOD)
                        .userId(ownerId)
                        .resource("/plm/drawing/view")
                        .payload(payload)
                        .build();
            });

            SynchronousProtectableDecisionService service = new SynchronousProtectableDecisionService(
                    publisher, listener, planeAgent, wrappedRepo);
            service.setChangedContextSensitive(SecurityZeroTrustProperties.ChangedContextSensitive.WAIT);

            // 1) Same context after agent report -> 5/5 PROCEED without 429
            MockHttpServletRequest ownerReq = new MockHttpServletRequest("GET", "/plm/drawing/view");
            RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(ownerReq));
            for (int i = 0; i < 5; i++) {
                assertThat(service.asyncGateWithEvent(mi, ownerAuth).gate())
                        .isEqualTo(SynchronousProtectableDecisionService.AsyncProtectableGate.PROCEED);
            }

            // 2) Owner switches session (changed context) under WAIT -> single ALLOW analysis, 5/5 pass without 429
            activeContext.set("ctx-owner-2");
            when(planeAgent.processSecurityEvent(any())).thenAnswer(inv -> {
                assertThat(rawRepo.saveFinalAction(ownerId, ZeroTrustAction.ALLOW, Map.of(
                        "observationId", "obs-owner-2", "processingGeneration", "2",
                        "contextBindingHash", "ctx-owner-2"))).isTrue();
                SecurityEventContext ctx = SecurityEventContext.builder()
                        .processingStatus(SecurityEventContext.ProcessingStatus.COMPLETED).build();
                ctx.addMetadata("processingResult", ProcessingResult.builder()
                        .success(true).action("ALLOW").llmDecisionPresent(true).build());
                return ctx;
            });
            MockHttpServletRequest req2 = new MockHttpServletRequest("GET", "/plm/drawing/view");
            RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(req2));
            assertThat(service.asyncGateWithEvent(mi, ownerAuth).gate())
                    .isEqualTo(SynchronousProtectableDecisionService.AsyncProtectableGate.PASS_AND_RECORD);
            for (int i = 0; i < 4; i++) {
                assertThat(service.asyncGateWithEvent(mi, ownerAuth).gate())
                        .isEqualTo(SynchronousProtectableDecisionService.AsyncProtectableGate.PROCEED);
            }

            // 3) P0-2 check: Follower waiting in answerAfter() for a changed context where another thread writes BLOCK
            //    must NOT bypass with PASS_AND_RECORD due to stale request-scoped PENDING_ANALYSIS cache
            String attackerId = "attacker-" + UUID.randomUUID().toString().substring(0, 6);
            assertThat(rawRepo.saveFinalAction(attackerId, ZeroTrustAction.ALLOW, Map.of(
                    "observationId", "obs-att-1", "processingGeneration", "1",
                    "contextBindingHash", "ctx-home"))).isTrue();
            Authentication attackerAuth = new UsernamePasswordAuthenticationToken(attackerId, "N/A");
            when(publisher.buildMethodAuthorizationEvent(mi, attackerAuth, true, null)).thenAnswer(inv -> {
                Map<String, Object> payload = new HashMap<>();
                payload.put("executionSubjectKind", "HUMAN_USER");
                payload.put("resourceSensitivity", "RESTRICTED");
                payload.put("resourceImportance", "SENSITIVE");
                payload.put("contextBindingHash", "ctx-stolen");
                return ZeroTrustSpringEvent.builder()
                        .category(ZeroTrustEventCategory.AUTHORIZATION)
                        .eventType(ZeroTrustSpringEvent.TYPE_AUTHORIZATION_METHOD)
                        .userId(attackerId)
                        .resource("/plm/drawing/view")
                        .payload(payload)
                        .build();
            });
            CountDownLatch leaderStarted = new CountDownLatch(1);
            CountDownLatch releaseLeader = new CountDownLatch(1);
            when(planeAgent.processSecurityEvent(any())).thenAnswer(inv -> {
                leaderStarted.countDown();
                releaseLeader.await(5, TimeUnit.SECONDS);
                assertThat(rawRepo.saveFinalAction(attackerId, ZeroTrustAction.BLOCK, Map.of(
                        "observationId", "obs-att-2", "processingGeneration", "2",
                        "contextBindingHash", "ctx-stolen"))).isTrue();
                SecurityEventContext ctx = SecurityEventContext.builder()
                        .processingStatus(SecurityEventContext.ProcessingStatus.COMPLETED).build();
                ctx.addMetadata("processingResult", ProcessingResult.builder()
                        .success(true).action("BLOCK").llmDecisionPresent(true).build());
                return ctx;
            });

            ExecutorService pool = Executors.newFixedThreadPool(2);
            try {
                Future<SynchronousProtectableDecisionService.AsyncProtectableGate> f1 = pool.submit(() -> {
                    RequestContextHolder.setRequestAttributes(
                            new ServletRequestAttributes(new MockHttpServletRequest("GET", "/plm/drawing/view")));
                    try (ApplicationNamespace.Scope ns = ApplicationNamespace.using(TEST_NAMESPACE)) {
                        return service.asyncGate(mi, attackerAuth);
                    } finally {
                        RequestContextHolder.resetRequestAttributes();
                    }
                });
                assertThat(leaderStarted.await(5, TimeUnit.SECONDS)).isTrue();
                Future<SynchronousProtectableDecisionService.AsyncProtectableGate> f2 = pool.submit(() -> {
                    RequestContextHolder.setRequestAttributes(
                            new ServletRequestAttributes(new MockHttpServletRequest("GET", "/plm/drawing/view")));
                    try (ApplicationNamespace.Scope ns = ApplicationNamespace.using(TEST_NAMESPACE)) {
                        return service.asyncGate(mi, attackerAuth);
                    } finally {
                        RequestContextHolder.resetRequestAttributes();
                    }
                });
                Thread.sleep(100L);
                releaseLeader.countDown();
                assertThat(f1.get(5, TimeUnit.SECONDS).restriction()).isEqualTo(ZeroTrustAction.BLOCK);
                assertThat(f2.get(5, TimeUnit.SECONDS).restriction()).isEqualTo(ZeroTrustAction.BLOCK);
            } finally {
                pool.shutdownNow();
            }
        }
    }

    @Test
    @DisplayName("B-09 & P1-4 (Real Redis): RestrictionRestorer restores SUSPENDED agents and releaseKillSwitch clears permanent BLOCK flags")
    void b09RestrictionRestorerRestoresSuspendedAgentsAndReleaseKillSwitchClearsBlock() {
        assumeTrue(redisAvailable, "Local Redis not reachable");
        try (ApplicationNamespace.Scope scope = ApplicationNamespace.using(TEST_NAMESPACE)) {
            ZeroTrustActionRedisRepository actions = new ZeroTrustActionRedisRepository(
                    objectRedisTemplate, stringRedisTemplate);
            IBlockedUserRecorder recorder = mock(IBlockedUserRecorder.class);
            SecurityContextDataStore contextStore = mock(SecurityContextDataStore.class);
            InMemoryAgentRegistry registry = new InMemoryAgentRegistry();

            String agentId = "agt-ks-" + UUID.randomUUID().toString().substring(0, 6);
            String clientId = agentId + "-client";
            registry.register(new AgentRegistrationRequest(null, agentId, "KillSwitch Agent", "AUTOMATION",
                    clientId, "sponsor-1", true));

            AgentContainmentService containment = new AgentContainmentService(
                    actions, registry, null, null, null, null);
            List<String> stopped = containment.killSwitch(null, "AUTOMATION", "admin", "emergency");
            assertThat(stopped).containsExactly(agentId);

            when(recorder.blocksInForce()).thenReturn(List.of());
            RestrictionRestorer restorer = new RestrictionRestorer(() -> actions, () -> recorder, () -> contextStore);
            restorer.setAgentRegistry(() -> registry);
            try {
                restorer.start();
                assertThat(actions.getCurrentAction(agentId)).isEqualTo(ZeroTrustAction.BLOCK);
                assertThat(actions.getCurrentAction(clientId)).isEqualTo(ZeroTrustAction.BLOCK);

                // Releasing kill switch must remove permanent BLOCK flags restored by RestrictionRestorer
                List<String> released = containment.releaseKillSwitch(null, "AUTOMATION", "admin", "all clear");
                assertThat(released).containsExactly(agentId);
                assertThat(actions.getCurrentAction(agentId)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
                assertThat(actions.getCurrentAction(clientId)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
            } finally {
                restorer.stop();
            }
        }
    }

    @Test
    @DisplayName("B-12 & P0-1/P1-2/P1-3 (Real Redis): ShadowAware wrapper invalidates request cache in awaitVerdict, preparedEvent avoids bridge contamination, and narrative refreshes firstClient TTL & falls back on Cluster")
    void b12ShadowAwareRequestCacheInvalidationPreparedEventParityAndClusterNarrativeFallback() throws Exception {
        assumeTrue(redisAvailable, "Local Redis not reachable");
        try (ApplicationNamespace.Scope scope = ApplicationNamespace.using(TEST_NAMESPACE)) {
            StringRedisTemplate spiedStrings = spy(stringRedisTemplate);
            ZeroTrustActionRedisRepository rawRepo = new ZeroTrustActionRedisRepository(
                    objectRedisTemplate, spiedStrings);
            ZeroTrustActionRepository wrappedRepo = ShadowAwareActionRepository.whenNotEnforcing(rawRepo, () -> true);
            String user = "b12-user-" + UUID.randomUUID();
            rawRepo.saveAction(user, ZeroTrustAction.ALLOW, Map.of("contextBindingHash", "ctx-b12"));

            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/plm/drawing/view");
            RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

            for (int i = 0; i < 6; i++) {
                assertThat(wrappedRepo.getCurrentAction(user, "ctx-b12")).isEqualTo(ZeroTrustAction.ALLOW);
            }
            verify(spiedStrings, times(1)).execute(any(), any(), any(), any(), any(Object[].class));

            // Write invalidates request-scoped cache immediately through ShadowAware wrapper
            wrappedRepo.saveAction(user, ZeroTrustAction.CHALLENGE, Map.of("contextBindingHash", "ctx-b12"));
            assertThat(wrappedRepo.getCurrentAction(user, "ctx-b12")).isEqualTo(ZeroTrustAction.CHALLENGE);
            verify(spiedStrings, times(2)).execute(any(), any(), any(), any(), any(Object[].class));

            // P0-1: ShadowAwareActionRepository.invalidateRequestCache() MUST allow awaitVerdict() to see concurrent ALLOW
            String behindUser = "b12-behind-" + UUID.randomUUID();
            ZeroTrustEventPublisher behindPublisher = mock(ZeroTrustEventPublisher.class);
            ZeroTrustEventListener behindListener = new ZeroTrustEventListener(
                    mock(SecurityEventPublisher.class), wrappedRepo, new SecurityZeroTrustProperties());
            SecurityPlaneAgent behindAgent = mock(SecurityPlaneAgent.class);
            when(behindAgent.isBehind()).thenReturn(true);
            MethodInvocation mi = mock(MethodInvocation.class);
            Authentication behindAuth = new UsernamePasswordAuthenticationToken(behindUser, "N/A");
            Map<String, Object> behindPayload = new HashMap<>();
            behindPayload.put("executionSubjectKind", "HUMAN_USER");
            behindPayload.put("resourceSensitivity", "RESTRICTED");
            behindPayload.put("resourceImportance", "SENSITIVE");
            behindPayload.put("contextBindingHash", "ctx-behind");
            ZeroTrustSpringEvent behindEvent = ZeroTrustSpringEvent.builder()
                    .category(ZeroTrustEventCategory.AUTHORIZATION)
                    .eventType(ZeroTrustSpringEvent.TYPE_AUTHORIZATION_METHOD)
                    .userId(behindUser)
                    .resource("/plm/drawing/view")
                    .payload(behindPayload)
                    .build();
            when(behindPublisher.buildMethodAuthorizationEvent(mi, behindAuth, true, null)).thenReturn(behindEvent);

            SynchronousProtectableDecisionService behindService = new SynchronousProtectableDecisionService(
                    behindPublisher, behindListener, behindAgent, wrappedRepo);
            RequestContextHolder.setRequestAttributes(
                    new ServletRequestAttributes(new MockHttpServletRequest("GET", "/plm/drawing/view")));
            CompletableFuture.runAsync(() -> {
                try (ApplicationNamespace.Scope bgScope = ApplicationNamespace.using(TEST_NAMESPACE)) {
                    Thread.sleep(100L);
                    rawRepo.saveFinalAction(behindUser, ZeroTrustAction.ALLOW, Map.of(
                            "observationId", "obs-behind-1", "processingGeneration", "1",
                            "contextBindingHash", "ctx-behind"));
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            });
            assertThat(behindService.asyncGate(mi, behindAuth))
                    .isEqualTo(SynchronousProtectableDecisionService.AsyncProtectableGate.PASS_AND_RECORD);

            // P1-2: publishPreparedMethodAuthorization must NOT contaminate bridgeAuthorizationEffect or conflict fields
            List<ZeroTrustSpringEvent> published = new ArrayList<>();
            ApplicationEventPublisher sink = ev -> {
                if (ev instanceof ZeroTrustSpringEvent zte) {
                    published.add(zte);
                }
            };
            ZeroTrustEventPublisher realPublisher = new ZeroTrustEventPublisher(sink, new TieredStrategyProperties());
            MockHttpServletRequest pubReq = new MockHttpServletRequest("GET", "/plm/drawing/view");
            RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(pubReq));
            ZeroTrustSpringEvent prepared = realPublisher.buildMethodAuthorizationEvent(null, behindAuth, true, null);
            assertThat(prepared.getPayload()).doesNotContainKey("bridgeAuthorizationEffect");
            assertThat(prepared.getPayload().get("authorizationEffectProvenance"))
                    .isEqualTo("METHOD_AUTHORIZATION_BEFORE_EXECUTION");

            realPublisher.publishPreparedMethodAuthorization(
                    prepared, true, null, ZeroTrustEventPublisher.METHOD_COMPLETED, null);
            realPublisher.publishPreparedMethodAuthorization(
                    prepared, false, "policy denied", ZeroTrustEventPublisher.METHOD_NOT_RUN, null);
            assertThat(published).hasSize(2);
            assertThat(published.get(0).getPayload()).doesNotContainKey("bridgeAuthorizationEffect");
            assertThat(published.get(0).getPayload().get("authorizationEffect")).isEqualTo("ALLOW");
            assertThat(published.get(0).getPayload().get("authorizationEffectProvenance"))
                    .isEqualTo("METHOD_AUTHORIZATION_CHECK");
            assertThat(published.get(1).getPayload()).doesNotContainKey("bridgeAuthorizationEffect");
            assertThat(published.get(1).getPayload()).doesNotContainKey("authorizationDecisionConflict");
            assertThat(published.get(1).getPayload().get("authorizationEffect")).isEqualTo("DENY");

            // P1-3: Pipelined narrative refreshes firstClient TTL and falls back cleanly on Redis Cluster UnsupportedOperationException
            RedisSecurityContextDataStore dataStore = new RedisSecurityContextDataStore(objectRedisTemplate);
            String sessionId = "sid-b12-" + UUID.randomUUID();
            long ts = System.currentTimeMillis();
            dataStore.recordSessionNarrativeStep(sessionId, ts, "READ", "/plm/drawing/view",
                    250L, "/plm/drawing/view", "windows|chrome|internal|10.0.0.1|ua");
            Long firstClientTtl = objectRedisTemplate.getExpire(
                    ZeroTrustRedisKeys.sessionFirstClient(sessionId), TimeUnit.SECONDS);
            assertThat(firstClientTtl).isNotNull().isPositive();
            assertThat(dataStore.getSessionStartedAt(sessionId)).isEqualTo(ts);
            assertThat(dataStore.getRecentSessionNarrativeActionFamilies(sessionId, 5)).containsExactly("READ");
            assertThat(dataStore.getRecentSessionProtectableAccesses(sessionId, 5)).containsExactly("/plm/drawing/view");
            assertThat(dataStore.getRecentSessionRequestIntervals(sessionId, 5)).containsExactly(250L);
            assertThat(dataStore.getSessionPreviousPath(sessionId)).isEqualTo("/plm/drawing/view");
            assertThat(dataStore.getSessionFirstClient(sessionId)).isEqualTo("windows|chrome|internal|10.0.0.1|ua");

            @SuppressWarnings("unchecked")
            RedisTemplate<String, Object> clusterSpiedTemplate = spy(objectRedisTemplate);
            doThrow(new UnsupportedOperationException("Redis Cluster pipelining is not supported"))
                    .when(clusterSpiedTemplate).executePipelined(any(SessionCallback.class));
            RedisSecurityContextDataStore clusterStore = new RedisSecurityContextDataStore(clusterSpiedTemplate);
            String clusterSid = "sid-b12-cluster-" + UUID.randomUUID();
            clusterStore.recordSessionNarrativeStep(clusterSid, ts, "READ", "/plm/drawing/view",
                    180L, "/plm/drawing/view", "linux|firefox|internal|10.0.0.2|ua");
            assertThat(clusterStore.getSessionStartedAt(clusterSid)).isEqualTo(ts);
            assertThat(clusterStore.getRecentSessionNarrativeActionFamilies(clusterSid, 5)).containsExactly("READ");
            assertThat(clusterStore.getRecentSessionProtectableAccesses(clusterSid, 5)).containsExactly("/plm/drawing/view");
            assertThat(clusterStore.getRecentSessionRequestIntervals(clusterSid, 5)).containsExactly(180L);
            assertThat(clusterStore.getSessionPreviousPath(clusterSid)).isEqualTo("/plm/drawing/view");
            assertThat(clusterStore.getSessionFirstClient(clusterSid)).isEqualTo("linux|firefox|internal|10.0.0.2|ua");
        }
    }
}
