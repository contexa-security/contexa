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

import io.contexa.contexacommon.annotation.Protectable;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.context.collector.ContextObservationRecorder;
import io.contexa.contexacore.autonomous.context.collector.DefaultSessionNarrativeCollector;
import io.contexa.contexacore.autonomous.event.SecurityEventPublisher;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustEventCategory;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustSpringEvent;
import io.contexa.contexacore.autonomous.event.listener.ZeroTrustEventListener;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRedisRepository;
import io.contexa.contexacore.autonomous.service.SecurityLearningService;
import io.contexa.contexacore.autonomous.service.UnanalysedRequestRecorder;
import io.contexa.contexacore.autonomous.service.VerificationLearningService;
import io.contexa.contexacore.autonomous.tiered.SecurityDecision;
import io.contexa.contexacore.autonomous.utils.ZeroTrustRedisKeys;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import io.contexa.contexacore.testsupport.RedisTestTemplates;
import io.contexa.contexacore.testsupport.TestStores;
import org.aopalliance.intercept.MethodInvocation;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.redis.RedisSystemException;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.SessionCallback;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Verifies the ENFORCE hot-path Redis optimizations against a live Redis using the production
 * {@code ContexaJsonRedisSerializer}: exact data parity, 1-RTT batching, deferred hydration on ALLOW reuse,
 * and preserved resend learning after step-up verification.
 */
class RedisHotPathOptimizationTest {

    private static LettuceConnectionFactory connectionFactory;
    private static RedisTemplate<String, Object> redisTemplate;
    private static StringRedisTemplate stringRedisTemplate;

    private String userId;
    private String sessionA;
    private String sessionB;
    private String sessionC;
    private ZeroTrustActionRedisRepository actionRepository;
    private RedisSecurityContextDataStore dataStore;

    @BeforeAll
    static void connect() {
        TestStores.Redis server = TestStores.redis();
        connectionFactory = new LettuceConnectionFactory(new RedisStandaloneConfiguration(server.host(), server.port()));
        connectionFactory.afterPropertiesSet();
        redisTemplate = RedisTestTemplates.newProductionAlignedRedisTemplate(connectionFactory);
        stringRedisTemplate = RedisTestTemplates.newStringRedisTemplate(connectionFactory);
    }

    @AfterAll
    static void disconnect() {
        if (connectionFactory != null) {
            connectionFactory.destroy();
        }
    }

    @BeforeEach
    void setUp() {
        String suffix = UUID.randomUUID().toString();
        userId = "hotpath-user-" + suffix;
        sessionA = "hotpath-sess-a-" + suffix;
        sessionB = "hotpath-sess-b-" + suffix;
        sessionC = "hotpath-sess-c-" + suffix;
        actionRepository = new ZeroTrustActionRedisRepository(redisTemplate, stringRedisTemplate);
        dataStore = new RedisSecurityContextDataStore(redisTemplate);
    }

    @AfterEach
    void tearDown() {
        RequestContextHolder.resetRequestAttributes();
        actionRepository.removeAllUserData(userId);
        dataStore.deleteUserData(userId);
        for (String session : List.of(sessionA, sessionB, sessionC)) {
            redisTemplate.delete(List.of(
                    ZeroTrustRedisKeys.sessionStartedAt(session),
                    ZeroTrustRedisKeys.sessionLastRequestTime(session),
                    ZeroTrustRedisKeys.sessionPreviousPath(session),
                    ZeroTrustRedisKeys.sessionNarrativeActions(session),
                    ZeroTrustRedisKeys.sessionProtectableAccesses(session),
                    ZeroTrustRedisKeys.sessionRequestIntervals(session),
                    ZeroTrustRedisKeys.sessionFirstClient(session),
                    ZeroTrustRedisKeys.sessionDecisions(session)));
        }
    }

    @Test
    @DisplayName("readStoredSecurityContext returns exact parity with individual reads in a single Redis pipeline RTT")
    void readStoredSecurityContextParityAndSinglePipelineRtt() {
        Instant stepUpAt = Instant.ofEpochMilli(1_770_000_000_000L);
        Instant mfaAt = Instant.ofEpochMilli(1_770_000_010_000L);
        long now = 1_770_000_060_000L;
        long windowStart = now - 15 * 60_000L;

        dataStore.markChallengeVerified(userId, "ctx-verified", stepUpAt);
        dataStore.markMfaVerified(userId, mfaAt);
        dataStore.recordLoginFailure(userId, "10.0.0.5", now - 20_000L);
        dataStore.recordLoginFailure(userId, "10.0.0.5", now - 10_000L);

        AtomicInteger pipelineCalls = new AtomicInteger();
        RedisTemplate<String, Object> countingTemplate = spy(redisTemplate);
        RedisSecurityContextDataStore countingStore = new RedisSecurityContextDataStore(countingTemplate);
        doAnswer(inv -> {
            pipelineCalls.incrementAndGet();
            return inv.callRealMethod();
        }).when(countingTemplate).executePipelined(any(SessionCallback.class));

        SecurityContextDataStore.StoredSecurityContextRead verifiedCtx = countingStore.readStoredSecurityContext(
                userId, "ctx-verified", true, true, windowStart, now);
        assertThat(pipelineCalls.get()).isEqualTo(1);
        assertThat(verifiedCtx.stepUpPassedAt()).isEqualTo(dataStore.getChallengeVerifiedAt(userId, "ctx-verified"));
        assertThat(verifiedCtx.lastMfaChecked()).isFalse();
        assertThat(verifiedCtx.failuresChecked()).isTrue();
        assertThat(verifiedCtx.failures()).isEqualTo(dataStore.findRecentLoginFailures(userId, windowStart, now)).isEqualTo(2);

        SecurityContextDataStore.StoredSecurityContextRead otherCtx = countingStore.readStoredSecurityContext(
                userId, "ctx-other", true, true, windowStart, now);
        assertThat(pipelineCalls.get()).isEqualTo(2);
        assertThat(otherCtx.stepUpPassedAt()).isNull();
        assertThat(otherCtx.lastMfaChecked()).isTrue();
        assertThat(otherCtx.lastMfaElsewhere()).isEqualTo(dataStore.getLastMfaVerifiedAt(userId)).isEqualTo(mfaAt);
        assertThat(otherCtx.failures()).isEqualTo(2);
    }

    @Test
    @DisplayName("recordUnanalysedSessionStep matches legacy multi-RTT writes byte-for-byte in a single Lua RTT and falls back on CROSSSLOT")
    void recordUnanalysedSessionStepParitySingleLuaRttAndCrossSlotFallback() {
        long t1 = 1_770_100_000_000L;
        long t2 = t1 + 350L;
        long tOutOfOrder = t1 + 100L;
        long tNonPrompt = t2 + 100L;

        // Baseline: legacy default multi-RTT implementation on sessionA
        SecurityContextDataStore baselineStore = new RedisSecurityContextDataStore(redisTemplate) {
            @Override
            public void recordUnanalysedSessionStep(
                    String sessionId, long requestTimestamp, boolean promptRelevantPath, String actionFamily,
                    String protectablePath, String currentPath, String firstClientEncoded, String decisionRecord,
                    String trackedUserId) {
                super.recordSessionNarrativeStep(sessionId, requestTimestamp, actionFamily, protectablePath,
                        promptRelevantPath ? computeInterval(sessionId, requestTimestamp) : null,
                        promptRelevantPath ? currentPath : null, promptRelevantPath ? firstClientEncoded : null);
                if (decisionRecord != null) {
                    super.addSessionDecision(sessionId, decisionRecord);
                }
                if (trackedUserId != null && !trackedUserId.isBlank()) {
                    super.trackUserSession(trackedUserId, sessionId);
                }
            }

            private Long computeInterval(String sessionId, long ts) {
                Long prev = peekSessionLastRequestTime(sessionId);
                return prev != null && ts >= prev ? ts - prev : null;
            }
        };

        // Optimized 1-RTT Lua path on sessionB with call counter
        AtomicInteger luaCalls = new AtomicInteger();
        AtomicInteger pipelineCalls = new AtomicInteger();
        RedisTemplate<String, Object> countingTemplate = spy(redisTemplate);
        doAnswer(inv -> {
            luaCalls.incrementAndGet();
            return inv.callRealMethod();
        }).when(countingTemplate).execute(any(RedisScript.class), any(List.class), any(Object[].class));
        doAnswer(inv -> {
            pipelineCalls.incrementAndGet();
            return inv.callRealMethod();
        }).when(countingTemplate).executePipelined(any(SessionCallback.class));
        RedisSecurityContextDataStore optimizedStore = new RedisSecurityContextDataStore(countingTemplate);

        // Execute identical 4-request sequence against baseline (sessionA) and 1-RTT Lua (sessionB)
        String dec1 = "ALLOW|GET|/api/owners|" + t1;
        String dec2 = "ALLOW|GET|/api/owners/1|" + t2;
        String dec3 = "ALLOW|GET|/api/owners/2|" + tOutOfOrder;
        String dec4 = "ALLOW|GET|/favicon.ico|" + tNonPrompt;

        baselineStore.recordUnanalysedSessionStep(sessionA, t1, true, "READ", "/api/owners", "/api/owners", "win|chrome|10.0.0.1", dec1, userId);
        baselineStore.recordUnanalysedSessionStep(sessionA, t2, true, "READ", "/api/owners/1", "/api/owners/1", "win|chrome|10.0.0.1", dec2, userId);
        baselineStore.recordUnanalysedSessionStep(sessionA, tOutOfOrder, true, "READ", "/api/owners/2", "/api/owners/2", "win|chrome|10.0.0.1", dec3, userId);
        baselineStore.setSessionStartedAtIfAbsent(sessionA, tNonPrompt);
        baselineStore.addSessionDecision(sessionA, dec4);

        optimizedStore.recordUnanalysedSessionStep(sessionB, t1, true, "READ", "/api/owners", "/api/owners", "win|chrome|10.0.0.1", dec1, userId);
        optimizedStore.recordUnanalysedSessionStep(sessionB, t2, true, "READ", "/api/owners/1", "/api/owners/1", "win|chrome|10.0.0.1", dec2, userId);
        optimizedStore.recordUnanalysedSessionStep(sessionB, tOutOfOrder, true, "READ", "/api/owners/2", "/api/owners/2", "win|chrome|10.0.0.1", dec3, userId);
        optimizedStore.recordUnanalysedSessionStep(sessionB, tNonPrompt, false, null, null, null, null, dec4, userId);

        assertThat(luaCalls.get()).as("4 unanalysed requests must execute exactly 4 Lua scripts (1 RTT each)").isEqualTo(4);
        assertThat(pipelineCalls.get()).as("Lua 1-RTT path must not trigger extra pipelines").isZero();

        assertThat(dataStore.getSessionStartedAt(sessionB)).isEqualTo(dataStore.getSessionStartedAt(sessionA)).isEqualTo(t1);
        assertThat(dataStore.getSessionLastRequestTime(sessionB)).isEqualTo(dataStore.getSessionLastRequestTime(sessionA)).isEqualTo(t2);
        assertThat(dataStore.getSessionPreviousPath(sessionB)).isEqualTo(dataStore.getSessionPreviousPath(sessionA)).isEqualTo("/api/owners/1");
        assertThat(dataStore.getSessionFirstClient(sessionB)).isEqualTo(dataStore.getSessionFirstClient(sessionA)).isEqualTo("win|chrome|10.0.0.1");
        assertThat(dataStore.getRecentSessionNarrativeActionFamilies(sessionB, 10))
                .isEqualTo(dataStore.getRecentSessionNarrativeActionFamilies(sessionA, 10))
                .containsExactly("READ", "READ", "READ");
        assertThat(dataStore.getRecentSessionProtectableAccesses(sessionB, 10))
                .isEqualTo(dataStore.getRecentSessionProtectableAccesses(sessionA, 10))
                .containsExactly("/api/owners", "/api/owners/2", "/api/owners/1");
        assertThat(dataStore.getRecentSessionRequestIntervals(sessionB, 10))
                .isEqualTo(dataStore.getRecentSessionRequestIntervals(sessionA, 10))
                .containsExactly(350L);
        assertThat(dataStore.getRecentSessionDecisions(sessionB, 10))
                .isEqualTo(dataStore.getRecentSessionDecisions(sessionA, 10))
                .containsExactly(dec1, dec2, dec3, dec4);
        assertThat(dataStore.getUserSessions(userId)).contains(sessionA, sessionB);

        // Verify CROSSSLOT fallback writes identically on sessionC
        AtomicBoolean injectCrossSlot = new AtomicBoolean(true);
        RedisTemplate<String, Object> crossSlotTemplate = spy(redisTemplate);
        doAnswer(inv -> {
            if (injectCrossSlot.compareAndSet(true, false)) {
                throw new RedisSystemException("CROSSSLOT Keys in request don't hash to the same slot", new RuntimeException("CROSSSLOT"));
            }
            return inv.callRealMethod();
        }).when(crossSlotTemplate).execute(any(RedisScript.class), any(List.class), any(Object[].class));
        RedisSecurityContextDataStore fallbackStore = new RedisSecurityContextDataStore(crossSlotTemplate);
        fallbackStore.recordUnanalysedSessionStep(sessionC, t1, true, "READ", "/api/owners", "/api/owners", "win|chrome|10.0.0.1", dec1, userId);

        assertThat(dataStore.getSessionStartedAt(sessionC)).isEqualTo(t1);
        assertThat(dataStore.getSessionPreviousPath(sessionC)).isEqualTo("/api/owners");
        assertThat(dataStore.getRecentSessionDecisions(sessionC, 10)).containsExactly(dec1);
        assertThat(dataStore.getUserSessions(userId)).contains(sessionC);
    }

    @Test
    @DisplayName("CURRENT_STATE_SCRIPT skips learnResent Redis check when no @verified stopped request exists, and runs learnResent when @verified is present")
    void currentStateScriptSkipsAndPreservesResendLearning() {
        actionRepository.saveActionWithPrevious(userId, ZeroTrustAction.ALLOW, "ctx-1");

        RedisSecurityContextDataStore storeSpy = spy(dataStore);
        SecurityLearningService learning = mock(SecurityLearningService.class);
        VerificationLearningService verification = new VerificationLearningService(storeSpy, learning, null, null);
        ContextObservationRecorder observationRecorder = new ContextObservationRecorder(storeSpy);
        DefaultSessionNarrativeCollector collector = new DefaultSessionNarrativeCollector(storeSpy, observationRecorder);
        UnanalysedRequestRecorder recorder = new UnanalysedRequestRecorder(collector, observationRecorder, null, null);
        recorder.setVerificationLearningService(verification);
        recorder.setActionRepository(actionRepository);

        // Request 1: normal ALLOW without @verified stopped request -> 0 calls to takeVerifiedStoppedRequest
        MockHttpServletRequest req1 = new MockHttpServletRequest("GET", "/api/owners");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(req1));
        assertThat(actionRepository.getCurrentAction(userId, "ctx-1")).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(actionRepository.hasVerifiedStoppedRequestsInCurrentRequest(userId)).isFalse();

        recorder.record(allowEvent("req-1", "GET", "/api/owners", sessionA), ZeroTrustAction.ALLOW);
        verify(storeSpy, never()).takeVerifiedStoppedRequest(any(), any());
        verify(learning, never()).learnVerifiedResend(any(), any(), any());

        // Now simulate a CHALLENGE-stopped request verified by step-up
        storeSpy.holdStoppedRequest(userId, "GET /api/owners");
        storeSpy.verifyStoppedRequests(userId, null);

        // Request 2 (new HTTP request): CURRENT_STATE_SCRIPT observes @verified=1 -> learnResent runs and learns!
        MockHttpServletRequest req2 = new MockHttpServletRequest("GET", "/api/owners");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(req2));
        assertThat(actionRepository.getCurrentAction(userId, "ctx-1")).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(actionRepository.hasVerifiedStoppedRequestsInCurrentRequest(userId)).isTrue();

        recorder.record(allowEvent("req-2", "GET", "/api/owners", sessionA), ZeroTrustAction.ALLOW);
        verify(storeSpy, times(1)).takeVerifiedStoppedRequest(eq(userId), eq("GET /api/owners"));
        verify(learning, times(1)).learnVerifiedResend(eq(userId), any(SecurityDecision.class), any(SecurityEvent.class));
    }

    @Test
    @DisplayName("Deferred stored security context skips Redis reads on ALLOW reuse and hydrates on LLM analysis entry")
    void deferredStoredSecurityContextSkipsOnAllowReuseAndHydratesOnAnalysis() throws Exception {
        Instant stepUpAt = Instant.ofEpochMilli(1_770_200_000_000L);
        long now = 1_770_200_060_000L;
        dataStore.markChallengeVerified(userId, "ctx-defer", stepUpAt);
        dataStore.recordLoginFailure(userId, "10.0.0.9", now - 5_000L);

        RedisSecurityContextDataStore storeSpy = spy(dataStore);
        SecurityEventPublisher genericPublisher = mock(SecurityEventPublisher.class);
        ApplicationEventPublisher springEvents = mock(ApplicationEventPublisher.class);
        ZeroTrustEventPublisher publisher = new ZeroTrustEventPublisher(springEvents, new TieredStrategyProperties());
        ReflectionTestUtils.setField(publisher, "securityContextDataStore", storeSpy);
        ReflectionTestUtils.setField(publisher, "securityPlaneProperties", new SecurityPlaneProperties());
        ReflectionTestUtils.setField(publisher, "actionRedisRepository", actionRepository);

        SecurityZeroTrustProperties ztProps = new SecurityZeroTrustProperties();
        ztProps.setMode(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
        ZeroTrustEventListener listener = new ZeroTrustEventListener(genericPublisher, actionRepository, ztProps);

        MethodInvocation invocation = mock(MethodInvocation.class);
        when(invocation.getMethod()).thenReturn(ProtectedSample.class.getDeclaredMethod("readOwners"));
        Authentication auth = new UsernamePasswordAuthenticationToken(userId, "n/a", List.of());

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/owners");
        request.setRemoteAddr("10.0.0.9");
        request.addHeader("User-Agent", "HotPathAgent/1.0");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

        // 1. ALLOW in force -> deferred event built, prepared-published, skipped by listener -> 0 stored context reads!
        ZeroTrustSpringEvent deferredAllow = publisher.buildDeferredMethodAuthorizationEvent(invocation, auth, true, null);
        String ctxHash = (String) deferredAllow.getPayload().get("contextBindingHash");
        actionRepository.saveActionWithPrevious(userId, ZeroTrustAction.ALLOW, ctxHash);
        actionRepository.invalidateRequestCache();

        publisher.publishPreparedMethodAuthorization(deferredAllow, true, null, ZeroTrustEventPublisher.METHOD_COMPLETED, null);
        ArgumentCaptor<ZeroTrustSpringEvent> publishedCaptor = ArgumentCaptor.forClass(ZeroTrustSpringEvent.class);
        verify(springEvents, times(1)).publishEvent(publishedCaptor.capture());

        listener.handleZeroTrustEvent(publishedCaptor.getValue());
        verify(genericPublisher, never()).publishGenericSecurityEvent(any());
        verify(storeSpy, never()).readStoredSecurityContext(any(), any(), eq(true), eq(true), any(Long.class), any(Long.class));
        verify(storeSpy, never()).getChallengeVerifiedAt(any(), any());
        verify(storeSpy, never()).getLastMfaVerifiedAt(any());
        verify(storeSpy, never()).findRecentLoginFailures(any(), any(Long.class), any(Long.class));

        // 2. PENDING_ANALYSIS (no active ALLOW) -> listener hydrates stored security context in 1 pipeline RTT before LLM!
        actionRepository.removeAllUserData(userId);
        actionRepository.invalidateRequestCache();
        dataStore.markChallengeVerified(userId, ctxHash, stepUpAt);

        ZeroTrustSpringEvent deferredPending = publisher.buildDeferredMethodAuthorizationEvent(invocation, auth, true, null);
        publisher.publishPreparedMethodAuthorization(deferredPending, true, null, ZeroTrustEventPublisher.METHOD_COMPLETED, null);
        verify(springEvents, times(2)).publishEvent(publishedCaptor.capture());

        listener.handleZeroTrustEvent(publishedCaptor.getValue());

        ArgumentCaptor<ZeroTrustSpringEvent> analysedCaptor = ArgumentCaptor.forClass(ZeroTrustSpringEvent.class);
        verify(genericPublisher, times(1)).publishGenericSecurityEvent(analysedCaptor.capture());
        assertThat(analysedCaptor.getValue().getPayload())
                .containsEntry("mfaVerified", true)
                .containsEntry("challengeVerifiedAt", stepUpAt.toString())
                .containsKey("failedLoginAttempts");
    }

    private ZeroTrustSpringEvent allowEvent(String requestId, String method, String uri, String sessionId) {
        Map<String, Object> payload = new HashMap<>();
        payload.put("requestId", requestId);
        payload.put("httpMethod", method);
        payload.put("requestUri", uri);
        payload.put("httpUri", uri);
        payload.put("requestPath", uri);
        payload.put("protectableDeclared", true);
        payload.put("protectableResourceId", "OwnerResource#findAll");
        return ZeroTrustSpringEvent.builder(this)
                .category(ZeroTrustEventCategory.AUTHORIZATION)
                .eventType(ZeroTrustSpringEvent.TYPE_AUTHORIZATION_METHOD)
                .userId(userId)
                .sessionId(sessionId)
                .clientIp("10.0.0.1")
                .userAgent("HotPathAgent/1.0")
                .resource(uri)
                .eventTimestamp(Instant.parse("2026-12-12T08:00:00Z"))
                .payload(payload)
                .build();
    }

    static class ProtectedSample {
        @Protectable
        public String readOwners() {
            return "ok";
        }
    }
}
