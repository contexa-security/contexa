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
package io.contexa.contexacore;

import com.github.benmanes.caffeine.cache.Cache;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.repository.AuditLogRepository;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.blocking.BlockingSignalBroadcaster;
import io.contexa.contexacore.autonomous.context.collector.ContextObservationRecorder;
import io.contexa.contexacore.autonomous.event.listener.KafkaSecurityEventCollector;
import io.contexa.contexacore.autonomous.handler.handler.SecurityDecisionEnforcementHandler;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRedisRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.service.IBlockedUserRecorder;
import io.contexa.contexacore.autonomous.service.SecurityLearningService;
import io.contexa.contexacore.autonomous.store.InMemorySecurityContextDataStore;
import io.contexa.contexacore.config.TieredLLMProperties;
import io.contexa.contexacore.monitoring.ai.AiSecurityDecisionObservationWriter;
import io.contexa.contexacore.properties.SecurityKafkaProperties;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.std.advisor.core.AdvisorRegistry;
import io.contexa.contexacore.std.llm.client.ExecutionContext;
import io.contexa.contexacore.std.llm.client.ProviderAwareChatOptionsFactory;
import io.contexa.contexacore.std.llm.client.UnifiedLLMOrchestrator;
import io.contexa.contexacore.std.llm.handler.StreamingHandler;
import io.contexa.contexacore.std.llm.strategy.ModelSelectionStrategy;
import io.contexa.contexacore.testsupport.RedisTestTemplates;
import io.contexa.contexacore.testsupport.TestStores;
import io.contexa.contexacore.util.SensitiveValueSanitizer;
import io.contexa.contexacore.verification.evidence.HmacEvidenceSigner;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.model.ChatResponse;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.ollama.api.OllamaChatOptions;
import org.springframework.ai.openai.OpenAiChatOptions;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.RedisSystemException;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.Cursor;
import org.springframework.data.redis.core.HashOperations;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.ScanOptions;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.data.redis.serializer.RedisSerializer;
import org.springframework.data.redis.serializer.StringRedisSerializer;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.support.Acknowledgment;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.SimpleTransactionStatus;
import reactor.core.publisher.Flux;
import tools.jackson.databind.ObjectMapper;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@DisplayName("Phase 0 core regression tests (R-02, R-03, R-09, R-10, R-11, R-12)")
class Phase0CoreRegressionTest {

    @Test
    @DisplayName("R-02: UnifiedLLMOrchestrator.stream() runs provider throttling off the caller thread")
    void streamThrottlesOnContexaBlockingSchedulerNotCallerThread() {
        ModelSelectionStrategy selection = mock(ModelSelectionStrategy.class);
        StreamingHandler streamingHandler = mock(StreamingHandler.class);
        TieredLLMProperties tiered = new TieredLLMProperties();
        AdvisorRegistry advisorRegistry = mock(AdvisorRegistry.class);
        SecurityPlaneProperties planeProps = new SecurityPlaneProperties();
        planeProps.getLlmProviderThrottle().setEnabled(true);
        planeProps.getLlmProviderThrottle().setOpenAiOnly(false);
        planeProps.getLlmProviderThrottle().setRequestsPerMinute(60);

        ChatModel model = new ChatModel() {
            @Override
            public ChatResponse call(Prompt prompt) {
                return null;
            }

            @Override
            public ChatOptions getOptions() {
                return OpenAiChatOptions.builder().model("gpt-4o-mini").build();
            }
        };
        when(selection.selectModel(any())).thenReturn(model);
        AtomicReference<String> streamSubscribeThread = new AtomicReference<>();
        when(streamingHandler.handleStreaming(any(), any(), any())).thenReturn(
                Flux.defer(() -> {
                    streamSubscribeThread.set(Thread.currentThread().getName());
                    return Flux.just("chunk-1");
                }));

        UnifiedLLMOrchestrator orchestrator = new UnifiedLLMOrchestrator(
                selection, streamingHandler, tiered, advisorRegistry, planeProps);
        ExecutionContext ctx = ExecutionContext.from(new Prompt("hello"));
        ctx.setAdvisorEnabled(false);

        String callerThread = Thread.currentThread().getName();
        List<String> chunks = orchestrator.stream(ctx).collectList().block(Duration.ofSeconds(5));

        assertThat(chunks).containsExactly("chunk-1");
        assertThat(ctx.getMetadata()).containsEntry("providerThrottleEnabled", true);
        assertThat(streamSubscribeThread.get()).isNotEqualTo(callerThread);
        assertThat(streamSubscribeThread.get()).startsWith("contexa-blocking");
    }

    @Test
    @DisplayName("R-03: CentralAuditFacade retries PostgreSQL advisory lock detection after a transient DB outage")
    void auditFacadeRecoversPostgresAdvisoryLockAfterTransientFailure() {
        AuditLogRepository repo = mock(AuditLogRepository.class);
        when(repo.findTopByEventCategoryAndRecordHashIsNotNullOrderByIdDesc(anyString())).thenReturn(Optional.empty());
        when(repo.save(any())).thenAnswer(inv -> inv.getArgument(0));
        ApplicationEventPublisher publisher = mock(ApplicationEventPublisher.class);
        PlatformTransactionManager txManager = mock(PlatformTransactionManager.class);
        when(txManager.getTransaction(any())).thenReturn(new SimpleTransactionStatus());

        JdbcOperations jdbc = mock(JdbcOperations.class);
        AtomicInteger productChecks = new AtomicInteger();
        when(jdbc.execute(any(ConnectionCallback.class))).thenAnswer(inv -> {
            if (productChecks.incrementAndGet() == 1) {
                throw new IllegalStateException("Transient PostgreSQL outage during first seal");
            }
            return "PostgreSQL";
        });

        CentralAuditFacade facade = new CentralAuditFacade(repo, publisher, new ObjectMapper());
        String base64Key = Base64.getEncoder()
                .encodeToString("secret-key-material-32-bytes-long".getBytes(StandardCharsets.UTF_8));
        facade.setEvidenceSigner(HmacEvidenceSigner.of(Map.of("k1", base64Key), "k1"));
        facade.setDistributedSealSupport(txManager, jdbc);

        AuditRecord record1 = AuditRecord.builder()
                .eventCategory(AuditEventCategory.SECURITY_DECISION)
                .principalName("user-1").resourceIdentifier("/api/a").decision("ALLOW").build();
        AuditRecord record2 = AuditRecord.builder()
                .eventCategory(AuditEventCategory.SECURITY_DECISION)
                .principalName("user-2").resourceIdentifier("/api/b").decision("ALLOW").build();

        facade.recordSync(record1);
        facade.recordSync(record2);

        assertThat(productChecks.get()).isEqualTo(2);
        verify(jdbc, times(1)).execute(contains("pg_advisory_xact_lock"));
    }

    @Test
    @DisplayName("R-09: OpenAiChatOptions with blank model hits L294 directly using resolved o4-mini modelName and clears verbosity; Ollama has no hardcoded qwen2.5:7b")
    void providerOptionsUsesResolvedModelNameAtL294AndRemovesHardcodedQwen25() {
        ExecutionContext ctx = ExecutionContext.from(new Prompt("check"));
        ctx.addMetadata("selectedModelProvider", "openai");
        ctx.addMetadata("openAiReasoningEffort", "low");
        ctx.addMetadata("openAiVerbosity", "low");

        ChatModel o4Model = new ChatModel() {
            @Override
            public ChatResponse call(Prompt prompt) {
                return null;
            }

            @Override
            public ChatOptions getOptions() {
                return OpenAiChatOptions.builder().model("o4-mini").build();
            }
        };
        // Explicit OpenAiChatOptions bypasses the L258 non-OpenAI rebuild block and hits L294 directly.
        // With blank model("") + pre-set verbosity("low"), pre-fix code passed options.getModel() ("") to
        // applyOpenAiRuntimeOptions, leaving verbosity="low" (HTTP 400 on o4-mini).
        OpenAiChatOptions explicitOpenAiBlankModel = OpenAiChatOptions.builder()
                .model("")
                .verbosity("low")
                .maxTokens(256)
                .build();

        String prop = "contexa.llm.model-capabilities.openai.max-completion-token-patterns";
        String previous = System.getProperty(prop);
        System.setProperty(prop, "o[134].*,gpt-5.*");
        try {
            assertThat(explicitOpenAiBlankModel.getModel()).isEmpty();
            ChatOptions normalized = ProviderAwareChatOptionsFactory.normalizeExplicitOptions(
                    explicitOpenAiBlankModel, ctx, o4Model);

            assertThat(normalized).isInstanceOf(OpenAiChatOptions.class);
            OpenAiChatOptions openAi = (OpenAiChatOptions) normalized;
            assertThat(openAi.getMaxCompletionTokens()).isEqualTo(256);
            assertThat(openAi.getReasoningEffort()).isEqualTo("low");
            assertThat(openAi.getVerbosity())
                    .as("Resolved o4-mini modelName at L294 must suppress and clear OpenAI verbosity")
                    .isNull();
        } finally {
            if (previous == null) {
                System.clearProperty(prop);
            } else {
                System.setProperty(prop, previous);
            }
        }

        ChatModel ollamaWithoutDefault = new ChatModel() {
            @Override
            public ChatResponse call(Prompt prompt) {
                return null;
            }

            @Override
            public ChatOptions getOptions() {
                return OllamaChatOptions.builder().build();
            }
        };
        ExecutionContext ollamaCtx = ExecutionContext.from(new Prompt("check"));
        ollamaCtx.setTier(1);
        ollamaCtx.setAnalysisLevel(ExecutionContext.AnalysisLevel.values()[0]);
        ChatOptions ollamaOpts = ProviderAwareChatOptionsFactory.buildRuntimeOptions(
                ollamaCtx, ollamaWithoutDefault, null);
        assertThat(ollamaOpts.getModel())
                .as("Must not fabricate unpulled qwen2.5:7b when no model is configured")
                .isNotEqualTo("qwen2.5:7b");
    }

    @Test
    @SuppressWarnings("unchecked")
    @DisplayName("R-10: ZeroTrustActionRedisRepository syncs/invalidates local restriction cache across saveAction, removeLogoutData, removeAllAgentData, and handles CROSSSLOT fallbacks safely")
    void redisActionRepoSyncsLocalCacheAndHandlesAllCrossSlotFallbacks() throws Exception {
        RedisTemplate<String, Object> redisTemplate = mock(RedisTemplate.class);
        StringRedisTemplate stringRedisTemplate = mock(StringRedisTemplate.class);
        HashOperations<String, Object, Object> hashOps = mock(HashOperations.class);
        ValueOperations<String, String> valueOps = mock(ValueOperations.class);

        when(redisTemplate.getKeySerializer()).thenReturn((RedisSerializer) new StringRedisSerializer());
        when(redisTemplate.getHashKeySerializer()).thenReturn((RedisSerializer) new StringRedisSerializer());
        when(redisTemplate.getHashValueSerializer()).thenReturn((RedisSerializer) new StringRedisSerializer());
        when(stringRedisTemplate.getKeySerializer()).thenReturn((RedisSerializer) new StringRedisSerializer());
        when(stringRedisTemplate.getValueSerializer()).thenReturn((RedisSerializer) new StringRedisSerializer());
        when(stringRedisTemplate.getHashKeySerializer()).thenReturn((RedisSerializer) new StringRedisSerializer());
        when(stringRedisTemplate.getHashValueSerializer()).thenReturn((RedisSerializer) new StringRedisSerializer());
        when(redisTemplate.opsForHash()).thenReturn(hashOps);
        when(stringRedisTemplate.opsForValue()).thenReturn(valueOps);
        when(stringRedisTemplate.opsForHash()).thenReturn(hashOps);
        when(hashOps.entries(anyString())).thenReturn(Map.of());

        ZeroTrustActionRedisRepository repo = new ZeroTrustActionRedisRepository(redisTemplate, stringRedisTemplate);
        Field restrictionsField = ZeroTrustActionRedisRepository.class.getDeclaredField("restrictionsRead");
        restrictionsField.setAccessible(true);
        Cache<String, ?> restrictionsCache = (Cache<String, ?>) restrictionsField.get(repo);

        // 1. saveAction(BLOCK) populates local restriction cache; saveAction(ALLOW) invalidates it.
        repo.saveAction("u-cache", ZeroTrustAction.BLOCK, Map.of("reason", "test"));
        assertThat(restrictionsCache.getIfPresent("u-cache")).isNotNull();
        repo.saveAction("u-cache", ZeroTrustAction.ALLOW, Map.of("reason", "cleared"));
        assertThat(restrictionsCache.getIfPresent("u-cache")).isNull();

        // 2. removeLogoutData invalidates local restriction cache when keys are deleted (including via CROSSSLOT fallback).
        repo.saveAction("u-logout", ZeroTrustAction.BLOCK, Map.of());
        assertThat(restrictionsCache.getIfPresent("u-logout")).isNotNull();
        when(stringRedisTemplate.execute(any(RedisScript.class), anyList(), any(Object[].class)))
                .thenThrow(new RedisSystemException("CROSSSLOT Keys in request don't hash to the same slot",
                        new RuntimeException("CROSSSLOT")));
        when(stringRedisTemplate.delete(anyString())).thenReturn(true);
        repo.removeLogoutData("u-logout");
        assertThat(restrictionsCache.getIfPresent("u-logout")).isNull();

        // 3. removeAllAgentData invalidates only agent entries while keeping human entry intact.
        repo.saveAction("alice", ZeroTrustAction.BLOCK, Map.of());
        repo.saveAction("alice::agent::bot-1", ZeroTrustAction.BLOCK, Map.of());
        assertThat(restrictionsCache.getIfPresent("alice")).isNotNull();
        assertThat(restrictionsCache.getIfPresent("alice::agent::bot-1")).isNotNull();
        Cursor<String> emptyCursor = mock(Cursor.class);
        when(stringRedisTemplate.scan(any(ScanOptions.class))).thenReturn(emptyCursor);
        repo.removeAllAgentData("alice");
        assertThat(restrictionsCache.getIfPresent("alice::agent::bot-1")).isNull();
        assertThat(restrictionsCache.getIfPresent("alice")).isNotNull();

        // 4. writeFinalAction CROSSSLOT uses single-key Lua; concurrent BLOCK after write triggers conditional single-key delete Lua.
        AtomicInteger singleKeyWriteCalls = new AtomicInteger();
        AtomicInteger conditionalDeleteCalls = new AtomicInteger();
        AtomicBoolean blockLanded = new AtomicBoolean(false);
        when(valueOps.get(anyString())).thenAnswer(inv -> blockLanded.get() ? "true" : null);
        when(stringRedisTemplate.execute(any(RedisScript.class), any(RedisSerializer.class), any(RedisSerializer.class),
                anyList(), any(Object[].class))).thenAnswer(inv -> {
            RedisScript<?> script = inv.getArgument(0);
            List<String> keys = inv.getArgument(3);
            if (keys.size() > 1) {
                throw new RedisSystemException("CROSSSLOT Keys in request don't hash to the same slot",
                        new RuntimeException("CROSSSLOT"));
            }
            if (script.getScriptAsString().contains("HGET") && script.getScriptAsString().contains("DEL")) {
                if (script.getScriptAsString().contains("HSET")) {
                    singleKeyWriteCalls.incrementAndGet();
                    blockLanded.set(true); // simulate concurrent BLOCK landing right after single-key ALLOW write
                    return 1L;
                }
                conditionalDeleteCalls.incrementAndGet();
                return 1L;
            }
            return 1L;
        });

        ZeroTrustActionRepository.FinalActionWrite raced = repo.writeFinalAction(
                "raced-user", ZeroTrustAction.ALLOW,
                Map.of("observationId", "obs-race", "processingGeneration", "gen-race"));
        assertThat(raced).isEqualTo(ZeroTrustActionRepository.FinalActionWrite.KEPT_STRICTER);
        assertThat(singleKeyWriteCalls.get()).isEqualTo(1);
        assertThat(conditionalDeleteCalls.get()).isEqualTo(1);

        // 5. holdChallengeForOtherSessions CROSSSLOT fallback runs without throwing.
        when(hashOps.entries(anyString())).thenReturn(Map.of("action", "CHALLENGE", "updatedAt", "2026-12-09T00:00:00Z"));
        when(stringRedisTemplate.getExpire(anyString(), any())).thenReturn(60_000L);
        repo.holdChallengeForOtherSessions("hold-user", "ctx-1");
        verify(hashOps, atLeastOnce()).put(anyString(), eq("ctx-1"), eq("1"));

        // 6. Real Redis smoke (when CONTEXA_TEST_REDIS_PORT is set): execute actual single-key Lua script on real Redis.
        Optional<TestStores.Redis> realRedis = TestStores.findRedis();
        if (realRedis.isPresent()) {
            LettuceConnectionFactory cf = new LettuceConnectionFactory(
                    new RedisStandaloneConfiguration(realRedis.get().host(), realRedis.get().port()));
            cf.afterPropertiesSet();
            try {
                ZeroTrustActionRedisRepository realRepo = new ZeroTrustActionRedisRepository(
                        RedisTestTemplates.newProductionAlignedRedisTemplate(cf),
                        RedisTestTemplates.newStringRedisTemplate(cf));
                String u = "phase0-r10-real-" + UUID.randomUUID();
                try {
                    realRepo.saveAction(u, ZeroTrustAction.BLOCK, Map.of("reason", "initial-block"));
                    // Invoke saveFinalActionCrossSlotFallback directly to execute SAVE_FINAL_ANALYSIS_SINGLE_KEY_SCRIPT on real Redis.
                    Method fallback = ZeroTrustActionRedisRepository.class.getDeclaredMethod(
                            "saveFinalActionCrossSlotFallback", String.class, ZeroTrustAction.class, Map.class,
                            boolean.class, List.class, List.class, boolean.class);
                    fallback.setAccessible(true);
                    Long kept = (Long) fallback.invoke(realRepo, u, ZeroTrustAction.ALLOW,
                            Map.of("observationId", "obs-1", "processingGeneration", "gen-1"),
                            true, List.of(ZeroTrustAction.BLOCK, ZeroTrustAction.ESCALATE),
                            List.of(ZeroTrustAction.CHALLENGE), true);
                    assertThat(kept).as("Single-key Lua on real Redis must refuse ALLOW over existing BLOCK").isEqualTo(0L);
                    assertThat(realRepo.getActionFromHash(u)).isEqualTo(ZeroTrustAction.BLOCK);
                } finally {
                    realRepo.removeAllUserData(u);
                }
            } finally {
                cf.destroy();
            }
        }
    }

    @Test
    @DisplayName("R-11: restoreFinalDecision does not write to shadowMemory when runtime mode is ENFORCE")
    void restoreFinalDecisionSkipsShadowMemoryInEnforceMode() {
        ZeroTrustActionRepository enforcedStore = mock(ZeroTrustActionRepository.class);
        ZeroTrustActionRepository shadowMemory = mock(ZeroTrustActionRepository.class);
        SecurityLearningService learning = mock(SecurityLearningService.class);
        IBlockedUserRecorder blockedRecorder = mock(IBlockedUserRecorder.class);
        BlockingSignalBroadcaster broadcaster = mock(BlockingSignalBroadcaster.class);
        AiSecurityDecisionObservationWriter writer = mock(AiSecurityDecisionObservationWriter.class);
        InMemorySecurityContextDataStore contextStore = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(contextStore);

        SecurityZeroTrustProperties enforceProps = new SecurityZeroTrustProperties();
        enforceProps.setMode(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
        SecurityDecisionEnforcementHandler handler = new SecurityDecisionEnforcementHandler(
                enforcedStore, learning, blockedRecorder, broadcaster, enforceProps, Runnable::run,
                () -> writer, contextStore, recorder);
        handler.setShadowMemory(shadowMemory);

        SecurityEvent event = SecurityEvent.builder().userId("alice").sessionId("s-1").sourceIp("10.0.0.1").build();
        AiSecurityDecisionObservationWriter.PersistedFinalDecision persistedShadow =
                new AiSecurityDecisionObservationWriter.PersistedFinalDecision(
                        "obs-shadow-1", null, "alice", "BLOCK", null, "gen-1", "req-1",
                        "SHADOW", "SHADOW", "shadow reasoning", Boolean.TRUE);

        handler.restoreFinalDecision(event, persistedShadow);

        verify(shadowMemory, never()).writeFinalAction(anyString(), any(), anyMap());
        verify(enforcedStore, never()).writeFinalAction(anyString(), any(), anyMap());
    }

    @Test
    @DisplayName("R-12: SensitiveValueSanitizer redacts Slack tokens, Korean RRN (1-4 & foreign 5-8), and US SSN")
    void sanitizerRedactsSlackRrnAndSsn() {
        String raw = "slack=xoxb-1234567890-abcdefghijk rrn=900101-1234567 foreign=900101-5234567 ssn=123-45-6789 ok=2026-12-09";
        String sanitized = SensitiveValueSanitizer.sanitizeText(raw);

        assertThat(sanitized).doesNotContain("xoxb-1234567890-abcdefghijk");
        assertThat(sanitized).doesNotContain("900101-1234567");
        assertThat(sanitized).doesNotContain("900101-5234567");
        assertThat(sanitized).doesNotContain("123-45-6789");
        assertThat(sanitized).contains("[REDACTED_TOKEN]");
        assertThat(sanitized).contains("[REDACTED_PII]");
        assertThat(sanitized).contains("ok=2026-12-09");
    }

    @Test
    @SuppressWarnings("unchecked")
    @DisplayName("R-12: KafkaSecurityEventCollector FIFO-evicts DLQ dedup cap without clearing recent offsets")
    void kafkaCollectorFifoEvictsDlqDedupWithoutClearingRecentOffsets() {
        KafkaTemplate<String, Object> kafkaTemplate = mock(KafkaTemplate.class);
        when(kafkaTemplate.send(any(ProducerRecord.class)))
                .thenReturn(CompletableFuture.completedFuture(null));
        SecurityKafkaProperties kafkaProps = new SecurityKafkaProperties();
        KafkaSecurityEventCollector collector = new KafkaSecurityEventCollector(
                new ObjectMapper(), kafkaTemplate, kafkaProps);
        Acknowledgment ack = mock(Acknowledgment.class);

        // Poison-pill invalid JSON dispatches to DLQ once on 1st attempt; fill > 4,096 cap.
        for (long offset = 0; offset < 4_100L; offset++) {
            long current = offset;
            assertThatThrownBy(() -> collector.consumeZeroTrustEvents("{bad-json", "security.events.auth", 0, current, ack))
                    .isInstanceOf(IllegalStateException.class);
        }
        long dispatchedBeforeRetry = (long) collector.getStatistics().get("dlq_dispatch_requested_count");
        assertThat(dispatchedBeforeRetry).isEqualTo(4_100L);

        // Redelivering the most recent offset (4099) MUST still be deduplicated (FIFO evicted oldest, never cleared all).
        assertThatThrownBy(() -> collector.consumeZeroTrustEvents("{bad-json", "security.events.auth", 0, 4_099L, ack))
                .isInstanceOf(IllegalStateException.class);
        long dispatchedAfterRetry = (long) collector.getStatistics().get("dlq_dispatch_requested_count");
        assertThat(dispatchedAfterRetry).isEqualTo(4_100L);
    }
}
