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
package io.contexa.contexacore.autonomous.tiered.strategy;

import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;
import java.time.Instant;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.never;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.SecurityResponse;
import io.contexa.contexacore.ThreatAssessment;
import io.contexa.contexacore.autonomous.learning.evidence.BaselineEvidenceStatus;
import io.contexa.contexacore.autonomous.saas.dto.BaselineSeedSnapshot;
import io.contexa.contexacore.autonomous.saas.learning.cohort.CohortSeedRuntimeWeightDecision;
import io.contexa.contexacore.autonomous.saas.learning.cohort.CohortSeedRuntimeWeightState;
import io.contexa.contexacore.autonomous.saas.PromptContextAuditForwardingService;
import io.contexa.contexacore.autonomous.saas.SaasBaselineSeedService;
import io.contexa.contexacore.autonomous.tiered.SecurityDecision;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionReasonCheck;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionRequest;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionResponse;
import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import io.contexa.contexacore.autonomous.context.decision.DecisionFacts;
import io.contexa.contexacore.autonomous.context.decision.PolicySatisfaction;
import io.contexa.contexacore.autonomous.context.support.PastDeniedDecisions;
import io.contexa.contexacore.autonomous.context.support.PastRecordCounts;
import io.contexa.contexacore.autonomous.context.support.PastRecordGroup;
import io.contexa.contexacore.autonomous.context.support.PastRecordQuery;
import io.contexa.contexacore.autonomous.context.support.PastRecordScope;
import io.contexa.contexacore.autonomous.tiered.prompt.MeasuredVariant;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionOutputContract;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionOutputContractV5;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionPromptBundles;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionStandardPromptTemplate;
import io.contexa.contexacore.autonomous.tiered.prompt.SimilarCases;
import io.contexa.contexacore.autonomous.tiered.util.SecurityEventEnricher;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import io.contexa.contexacore.autonomous.baseline.BaselineLearningService;
import io.contexa.contexacore.autonomous.baseline.DecisionBaselines;
import io.contexa.contexacommon.security.baseline.BaselineVector;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import io.contexa.contexacore.std.components.prompt.PromptBudgetProfile;
import io.contexa.contexacore.std.components.prompt.PromptRuntimeTelemetrySupport;
import io.contexa.contexacore.std.pipeline.processor.SecurityDecisionV1OutputInspector;
import io.contexa.contexacore.std.labs.behavior.BehaviorVectorService;
import io.contexa.contexacore.std.llm.client.ExecutionContext;
import io.contexa.contexacore.std.llm.client.StructuredOutputMode;
import io.contexa.contexacore.std.llm.strategy.ModelSelectionStrategy;
import io.contexa.contexacore.std.llm.client.UnifiedLLMOrchestrator;
import io.contexa.contexacore.std.rag.service.UnifiedVectorService;
import io.contexa.contexacore.std.security.AuthorizedPromptContext;
import io.contexa.contexacore.std.security.PromptContextAuthorizationService;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.extension.ExtendWith;
import io.contexa.contexacore.autonomous.context.decision.MinimumActionRules;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.ArgumentMatchers;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.quality.Strictness;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.model.ChatResponse;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.document.Document;
import org.springframework.ai.openai.OpenAiChatOptions;
import org.springframework.ai.embedding.Embedding;
import org.springframework.ai.embedding.EmbeddingModel;
import org.springframework.ai.embedding.EmbeddingRequest;
import org.springframework.ai.embedding.EmbeddingResponse;
import org.springframework.ai.vectorstore.SearchRequest;
import org.springframework.ai.vectorstore.SimpleVectorStore;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;


@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class AbstractTieredStrategyTest {

    @Mock
    private UnifiedLLMOrchestrator llmOrchestrator;

    @Mock
    private SecurityEventEnricher eventEnricher;

    @Mock
    private SecurityDecisionStandardPromptTemplate promptTemplate;

    @Mock
    private BehaviorVectorService behaviorVectorService;

    @Mock
    private UnifiedVectorService unifiedVectorService;

    @Mock
    private BaselineLearningService baselineLearningService;

    @Mock
    private PromptContextAuthorizationService promptContextAuthorizationService;

    @Mock
    private PromptContextAuditForwardingService promptContextAuditForwardingService;

    private TieredStrategyProperties tieredStrategyProperties;

    private ConcreteStrategy strategy;

    @BeforeEach
    void setUp() {
        tieredStrategyProperties = new TieredStrategyProperties();
        strategy = new ConcreteStrategy(
                eventEnricher,
                promptTemplate,
                behaviorVectorService,
                unifiedVectorService,
                baselineLearningService,
                promptContextAuthorizationService,
                promptContextAuditForwardingService,
                tieredStrategyProperties
        );
    }

    @Test
    @DisplayName("the strategy reads a change of device or network within the session the event carries")
    void hydrate_readsTheSessionsChangedPartsFromTheEvent() {
        SecurityEvent event = SecurityEvent.builder().eventId("evt-moved").build();
        event.addMetadata("sessionDeviceChange", "Chrome/140 on WINDOWS -> Safari/17 on MAC");
        event.addMetadata("sessionNetworkChange", "10.40.12.0/24 -> 203.0.113.0/24");
        SecurityDecisionStandardPromptTemplate.BehaviorAnalysis analysis =
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis();

        strategy.hydrateBehaviorAnalysisRuntimeFacts(analysis, event);

        assertThat(analysis.getSessionDeviceChange()).isEqualTo("Chrome/140 on WINDOWS -> Safari/17 on MAC");
        assertThat(analysis.getSessionNetworkChange()).isEqualTo("10.40.12.0/24 -> 203.0.113.0/24");
    }

    @Test
    @DisplayName("parseJsonResponse should return valid SecurityResponse for well-formed JSON")
    void parseJsonResponse_validJson_returnsSecurityResponse() {
        String json = "{\"riskScore\":0.5,\"confidence\":0.8,\"action\":\"ALLOW\",\"reasoning\":\"Normal activity\"}";

        SecurityResponse response = strategy.callParseJsonResponse(json);

        assertThat(response).isNotNull();
        assertThat(response.getRiskScore()).isEqualTo(0.5);
        assertThat(response.getConfidence()).isEqualTo(0.8);
        assertThat(response.getAction()).isEqualTo("ALLOW");
    }

    @Test
    @DisplayName("parseJsonResponse should return default ESCALATE response for malformed JSON")
    void parseJsonResponse_malformedJson_returnsDefaultEscalateResponse() {
        String malformedJson = "not-a-json-at-all";

        SecurityResponse response = strategy.callParseJsonResponse(malformedJson);

        assertThat(response).isNotNull();
        assertThat(response.getAction()).isEqualTo(ZeroTrustAction.ESCALATE.name());
        assertThat(response.getReasoning()).contains("[AI Native]");
    }

    @Test
    @DisplayName("validateAndFixResponse should clamp riskScore to 0.0-1.0 range")
    void validateAndFixResponse_outOfRangeRiskScore_clampedToValidRange() {
        SecurityResponse response = SecurityResponse.builder()
                .riskScore(1.5)
                .confidence(-0.3)
                .action("ALLOW")
                .reasoning("test")
                .build();

        SecurityResponse validated = strategy.callValidateAndFixResponse(response);

        assertThat(validated.getRiskScore()).isEqualTo(1.0);
        assertThat(validated.getConfidence()).isEqualTo(0.0);
    }

    @Test
    @DisplayName("validateAndFixResponse should preserve values within 0.0-1.0 range")
    void validateAndFixResponse_validRange_preservesValues() {
        SecurityResponse response = SecurityResponse.builder()
                .riskScore(0.5)
                .confidence(0.7)
                .action("BLOCK")
                .reasoning("test")
                .build();

        SecurityResponse validated = strategy.callValidateAndFixResponse(response);

        assertThat(validated.getRiskScore()).isEqualTo(0.5);
        assertThat(validated.getConfidence()).isEqualTo(0.7);
        assertThat(validated.getAction()).isEqualTo("BLOCK");
    }

    @Test
    @DisplayName("createDefaultResponse should return ESCALATE action with AI Native reasoning")
    void createDefaultResponse_returnsEscalateWithAiNativeReasoning() {
        SecurityResponse response = strategy.callCreateDefaultResponse();

        assertThat(response).isNotNull();
        assertThat(response.getAction()).isEqualTo(ZeroTrustAction.ESCALATE.name());
        assertThat(response.getReasoning()).contains("[AI Native]");
        assertThat(response.getReasoning()).contains("TestLayer");
    }

    @Test
    @DisplayName("mapStringToAction should convert ALLOW string to ZeroTrustAction.ALLOW")
    void mapStringToAction_allowString_returnsAllowAction() {
        ZeroTrustAction action = strategy.callMapStringToAction("ALLOW");
        assertThat(action).isEqualTo(ZeroTrustAction.ALLOW);
    }

    @Test
    @DisplayName("mapStringToAction should convert BLOCK string to ZeroTrustAction.BLOCK")
    void mapStringToAction_blockString_returnsBlockAction() {
        ZeroTrustAction action = strategy.callMapStringToAction("BLOCK");
        assertThat(action).isEqualTo(ZeroTrustAction.BLOCK);
    }

    @Test
    @DisplayName("mapStringToAction should convert unknown string to ZeroTrustAction.ESCALATE")
    void mapStringToAction_unknownString_returnsEscalate() {
        ZeroTrustAction action = strategy.callMapStringToAction("INVALID_ACTION");
        assertThat(action).isEqualTo(ZeroTrustAction.ESCALATE);
    }

    @Test
    @DisplayName("mapStringToAction should handle null input as ESCALATE")
    void mapStringToAction_nullInput_returnsEscalate() {
        ZeroTrustAction action = strategy.callMapStringToAction(null);
        assertThat(action).isEqualTo(ZeroTrustAction.ESCALATE);
    }

    @Test
    @DisplayName("cacheEscalationContext should store and retrieve session context by eventId")
    void cacheEscalationContext_storesSessionContext_retrievable() {
        String eventId = "test-event-001";
        SecurityDecisionStandardPromptTemplate.SessionContext sessionCtx = new SecurityDecisionStandardPromptTemplate.SessionContext();
        sessionCtx.setSessionId("session-123");
        sessionCtx.setUserId("user-456");

        AbstractTieredStrategy.cacheEscalationContext(eventId, sessionCtx, null, null);

        SecurityDecisionStandardPromptTemplate.SessionContext cached = AbstractTieredStrategy.getCachedSessionContext(eventId);
        assertThat(cached).isNotNull();
        assertThat(cached.getSessionId()).isEqualTo("session-123");
        assertThat(cached.getUserId()).isEqualTo("user-456");
    }

    @Test
    @DisplayName("cacheEscalationContext should store and retrieve behavior analysis by eventId")
    void cacheEscalationContext_storesBehaviorAnalysis_retrievable() {
        String eventId = "test-event-002";
        SecurityDecisionStandardPromptTemplate.BehaviorAnalysis behaviorCtx = new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis();
        behaviorCtx.setBaselineEstablished(true);

        AbstractTieredStrategy.cacheEscalationContext(eventId, null, behaviorCtx, null);

        SecurityDecisionStandardPromptTemplate.BehaviorAnalysis cached = AbstractTieredStrategy.getCachedBehaviorAnalysis(eventId);
        assertThat(cached).isNotNull();
        assertThat(cached.isBaselineEstablished()).isTrue();
    }

    @Test
    @DisplayName("cacheEscalationContext should store and retrieve RAG documents by eventId")
    void cacheEscalationContext_storesRagDocuments_retrievable() {
        String eventId = "test-event-003";
        List<Document> ragDocs = List.of(new Document("test document content"));

        AbstractTieredStrategy.cacheEscalationContext(eventId, null, null, ragDocs);

        List<Document> cached = AbstractTieredStrategy.getCachedRagDocuments(eventId);
        assertThat(cached).isNotNull();
        assertThat(cached).hasSize(1);
    }

    @Test
    @DisplayName("context retrieval purpose should remain stable across analysis layers")
    void getContextRetrievalPurpose_returnsStableSecurityInvestigationPurpose() {
        assertThat(strategy.getContextRetrievalPurposeForTest()).isEqualTo("security_investigation");
    }

    @Test
    @DisplayName("getCachedSessionContext should return null for null eventId")
    void getCachedSessionContext_nullEventId_returnsNull() {
        SecurityDecisionStandardPromptTemplate.SessionContext cached = AbstractTieredStrategy.getCachedSessionContext(null);
        assertThat(cached).isNull();
    }

    @Test
    @DisplayName("getCachedBehaviorAnalysis should return null for unknown eventId")
    void getCachedBehaviorAnalysis_unknownEventId_returnsNull() {
        SecurityDecisionStandardPromptTemplate.BehaviorAnalysis cached = AbstractTieredStrategy.getCachedBehaviorAnalysis("non-existent-id");
        assertThat(cached).isNull();
    }

    @Test
    @DisplayName("BaseSessionContext should copy immutable recent actions into mutable storage")
    void baseSessionContext_setRecentActions_shouldCreateMutableCopy() {
        AbstractTieredStrategy.BaseSessionContext sessionContext = new AbstractTieredStrategy.BaseSessionContext();

        sessionContext.setRecentActions(List.of("10:30 | GET /admin/api/security-test/sensitive/resource-001"));
        sessionContext.getRecentActions().add("10:31 | GET /admin/api/security-test/sensitive/resource-001");

        assertThat(sessionContext.getRecentActions())
                .containsExactly(
                        "10:30 | GET /admin/api/security-test/sensitive/resource-001",
                        "10:31 | GET /admin/api/security-test/sensitive/resource-001");
    }

    @Test
    @DisplayName("BaseSessionContext measures a session from its first event to its latest one on the event clock")
    void baseSessionContext_measuresTheSessionOnTheEventClock() {
        AbstractTieredStrategy.BaseSessionContext sessionContext = new AbstractTieredStrategy.BaseSessionContext();
        Instant start = Instant.parse("2026-09-30T03:15:00Z");

        sessionContext.setStartTime(start);
        sessionContext.recordEventTime(start.plusSeconds(360));
        sessionContext.recordEventTime(start.plusSeconds(120));

        // A late, older event does not shorten the session; the server clock plays no part.
        assertThat(sessionContext.getSessionDuration()).isEqualTo(6);
    }

    @Test
    @DisplayName("capturePromptRuntimeTelemetry should copy prompt runtime facts into mutable event metadata")
    void capturePromptRuntimeTelemetry_copiesRuntimeFacts() {
        SecurityEvent event = SecurityEvent.builder()
                .metadata(Map.of("existingKey", "existingValue"))
                .build();
        SecurityDecisionResponse response = new SecurityDecisionResponse();
        response.withMetadata("promptVersion", "2026.03.27-e0.2");
        response.withMetadata("promptHash", "sha256:test-prompt");
        response.withMetadata("budgetProfile", "CORTEX_L2_STANDARD");
        response.withMetadata("promptEvidenceCompleteness", "SUFFICIENT");
        response.withMetadata("promptSectionSet", List.of("CURRENT_REQUEST", "ROLE_SCOPE"));
        response.withMetadata("officialVerificationPinnedModelId", "qwen3:8b");
        response.withMetadata("officialVerificationTemperature", 0.0d);
        response.withMetadata("officialVerificationTopP", 0.2d);
        response.withMetadata("officialVerificationSeed", 7);
        response.withMetadata("officialVerificationMaxTokens", 96);
        response.withMetadata("officialVerificationDisableRetries", true);

        strategy.capturePromptRuntimeTelemetryForTest(event, response);

        assertThat(event.getMetadata())
                .containsEntry("existingKey", "existingValue")
                .containsEntry("promptVersion", "2026.03.27-e0.2")
                .containsEntry("promptHash", "sha256:test-prompt")
                .containsEntry("budgetProfile", "CORTEX_L2_STANDARD")
                .containsEntry("promptEvidenceCompleteness", "SUFFICIENT")
                .containsEntry("promptRuntimeTelemetryLinked", true)
                .containsEntry("promptRuntimeTelemetryLayer", "TestLayer")
                .doesNotContainKeys("officialVerificationPinnedModelId", "officialVerificationTemperature", "officialVerificationTopP", "officialVerificationSeed", "officialVerificationMaxTokens", "officialVerificationDisableRetries");
        assertThat(event.getMetadata().get("promptSectionSet")).isEqualTo(List.of("CURRENT_REQUEST", "ROLE_SCOPE"));
        assertThat(event.getMetadata()).isInstanceOf(LinkedHashMap.class);
    }

    /** The provider call time is kept once, and the layer copy under the same name. */
    @Test
    @DisplayName("The provider call time is kept once and its layer copy under the same name")
    void theProviderCallTimeIsKeptOnceAndItsLayerCopyUnderTheSameName() {
        SecurityEvent event = SecurityEvent.builder().metadata(new LinkedHashMap<>()).build();
        SecurityDecisionResponse response = new SecurityDecisionResponse();
        response.withMetadata("providerCallMs", 1234L);
        response.withMetadata("openAiCallMs", 1234L);

        strategy.capturePromptRuntimeTelemetryForTest(event, response);

        assertThat(event.getMetadata())
                .containsEntry("providerCallMs", 1234L)
                .containsEntry("testlayerProviderCallMs", 1234L)
                .doesNotContainKeys("openAiCallMs", "testlayerOpenAiCallMs");
    }

    /** The raw answers reach the event, and a new run clears them first. */
    @Test
    @DisplayName("The raw answers reach the event and a new run clears them")
    void theRawAnswersReachTheEventAndANewRunClearsThem() {
        SecurityEvent event = SecurityEvent.builder().metadata(new LinkedHashMap<>()).build();
        SecurityDecisionResponse response = new SecurityDecisionResponse();
        response.withMetadata("promptHash", "sha256:test-prompt");
        response.withMetadata("securityDecisionRawOutput", "{\"action\":\"ALLOW\"}");
        response.withMetadata("securityDecisionInitialRawOutput", "{\"action\":\"CHALLENGE\"}");

        strategy.capturePromptRuntimeTelemetryForTest(event, response);
        Map<String, Object> captured = new LinkedHashMap<>(event.getMetadata());
        strategy.clearPromptRuntimeTelemetryForTest(event);

        assertThat(captured)
                .containsEntry("securityDecisionRawOutput", "{\"action\":\"ALLOW\"}")
                .containsEntry("securityDecisionInitialRawOutput", "{\"action\":\"CHALLENGE\"}");
        assertThat(event.getMetadata()).doesNotContainKeys("securityDecisionRawOutput", "securityDecisionInitialRawOutput");
    }

    /**
     * The output retries of every layer stay with the event in the order they were asked, each naming its
     * layer, when the next layer clears the telemetry of the one before; the single retry fields hold the last layer's
     * (here the first layer's truncated retry, then the second layer's corrective retry).
     */
    @Test
    @DisplayName("The output retries of every layer stay with the event in their order")
    void theOutputRetriesOfEveryLayerStayWithTheEventInTheirOrder() {
        SecurityEvent event = SecurityEvent.builder().metadata(new LinkedHashMap<>()).build();
        SecurityDecisionResponse first = new SecurityDecisionResponse();
        first.withMetadata("securityDecisionOutputRetryReason", "OUTPUT_TRUNCATED");
        first.withMetadata(PromptRuntimeTelemetrySupport.OUTPUT_RETRIES, List.of(Map.of("reason", "OUTPUT_TRUNCATED",
                "succeeded", false, "failureReason", "REASON_CODE_MISMATCH")));
        SecurityDecisionResponse second = new SecurityDecisionResponse();
        second.withMetadata("securityDecisionOutputRetryReason", "REASON_CODE_MISMATCH");
        second.withMetadata(PromptRuntimeTelemetrySupport.OUTPUT_RETRIES, List.of(Map.of("reason",
                "REASON_CODE_MISMATCH", "succeeded", false, "failureReason", "REASON_CODE_MISMATCH")));
        Layer2ConcreteStrategy layer2 = new Layer2ConcreteStrategy(eventEnricher, promptTemplate,
                behaviorVectorService, unifiedVectorService, baselineLearningService,
                promptContextAuthorizationService, promptContextAuditForwardingService, tieredStrategyProperties);

        strategy.clearPromptRuntimeTelemetryForTest(event);
        strategy.capturePromptRuntimeTelemetryForTest(event, first);
        layer2.clearPromptRuntimeTelemetryForTest(event);
        layer2.capturePromptRuntimeTelemetryForTest(event, second);

        assertThat(event.getMetadata().get(PromptRuntimeTelemetrySupport.OUTPUT_RETRIES)).isEqualTo(List.of(
                Map.of("layer", "TestLayer", "reason", "OUTPUT_TRUNCATED", "succeeded", false,
                        "failureReason", "REASON_CODE_MISMATCH"),
                Map.of("layer", "Layer2-Test", "reason", "REASON_CODE_MISMATCH", "succeeded", false,
                        "failureReason", "REASON_CODE_MISMATCH")));
        assertThat(event.getMetadata()).containsEntry("securityDecisionOutputRetryReason", "REASON_CODE_MISMATCH");
    }

    /**
     * The decision rule a layer's answer still broke after its retry stays with the event, beside the other
     * layer's; the layer running again replaces its entry, and a run of it without a broken rule removes it.
     */
    @Test
    @DisplayName("The rule each layers answer still broke stays with the event")
    void theRuleEachLayersAnswerStillBrokeStaysWithTheEvent() {
        SecurityEvent event = SecurityEvent.builder().metadata(new LinkedHashMap<>()).build();
        SecurityDecisionResponse first = new SecurityDecisionResponse();
        first.withMetadata(SecurityDecisionV1OutputInspector.V1_RULE_BREACH, "BLOCK_WITHOUT_DECISIVE_EVIDENCE");
        SecurityDecisionResponse second = new SecurityDecisionResponse();
        second.withMetadata(SecurityDecisionV1OutputInspector.V1_RULE_BREACH, "REQUIRED_BLOCK_BOUNDARY_ACTION_MISMATCH");
        Layer2ConcreteStrategy layer2 = new Layer2ConcreteStrategy(eventEnricher, promptTemplate,
                behaviorVectorService, unifiedVectorService, baselineLearningService,
                promptContextAuthorizationService, promptContextAuditForwardingService, tieredStrategyProperties);

        strategy.capturePromptRuntimeTelemetryForTest(event, first);
        layer2.capturePromptRuntimeTelemetryForTest(event, second);

        assertThat(event.getMetadata().get(PromptRuntimeTelemetrySupport.RULE_BREACHES)).isEqualTo(List.of(
                Map.of("layer", "TestLayer", "rule", "BLOCK_WITHOUT_DECISIVE_EVIDENCE"),
                Map.of("layer", "Layer2-Test", "rule", "REQUIRED_BLOCK_BOUNDARY_ACTION_MISMATCH")));

        // the second layer runs again and keeps the rules this time; the first layer's breach stays
        layer2.capturePromptRuntimeTelemetryForTest(event, new SecurityDecisionResponse());
        assertThat(event.getMetadata().get(PromptRuntimeTelemetrySupport.RULE_BREACHES)).isEqualTo(List.of(
                Map.of("layer", "TestLayer", "rule", "BLOCK_WITHOUT_DECISIVE_EVIDENCE")));
        strategy.capturePromptRuntimeTelemetryForTest(event, new SecurityDecisionResponse());
        assertThat(event.getMetadata()).doesNotContainKey(PromptRuntimeTelemetrySupport.RULE_BREACHES);
    }

    @Test
    @DisplayName("clearPromptRuntimeTelemetry should remove stale prompt runtime facts")
    void clearPromptRuntimeTelemetry_removesStaleFacts() {
        SecurityEvent event = SecurityEvent.builder()
                .metadata(new LinkedHashMap<>(Map.ofEntries(
                        Map.entry("promptVersion", "stale-version"),
                        Map.entry("promptHash", "sha256:stale"),
                        Map.entry("budgetProfile", "CORTEX_L1_STANDARD"),
                        Map.entry("officialVerificationDecisionBoundaryMode", "OFFICIAL_VERIFICATION_RUNTIME"),
                        Map.entry("officialVerificationPinnedModelId", "qwen3:8b"),
                        Map.entry("officialVerificationTemperature", 0.0d),
                        Map.entry("officialVerificationTopP", 0.2d),
                        Map.entry("officialVerificationSeed", 7),
                        Map.entry("officialVerificationMaxTokens", 96),
                        Map.entry("promptRuntimeTelemetryLinked", true),
                        Map.entry("promptRuntimeTelemetryLayer", "Layer1"),
                        Map.entry("preserveKey", "preserveValue"))))
                .build();

        strategy.clearPromptRuntimeTelemetryForTest(event);

        assertThat(event.getMetadata())
                .doesNotContainKeys(
                        "promptVersion",
                        "promptHash",
                        "budgetProfile",
                        "promptRuntimeTelemetryLinked",
                        "promptRuntimeTelemetryLayer")
                .containsEntry("officialVerificationDecisionBoundaryMode", "OFFICIAL_VERIFICATION_RUNTIME")
                .containsEntry("officialVerificationPinnedModelId", "qwen3:8b")
                .containsEntry("officialVerificationTemperature", 0.0d)
                .containsEntry("officialVerificationTopP", 0.2d)
                .containsEntry("officialVerificationSeed", 7)
                .containsEntry("officialVerificationMaxTokens", 96)
                .containsEntry("preserveKey", "preserveValue");
    }

    @Test
    @DisplayName("buildSecurityDecisionRequest should ignore prompt budget profile from event metadata")
    void buildSecurityDecisionRequest_shouldIgnorePromptBudgetProfileFromEventMetadata() {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-budget-profile")
                .metadata(new LinkedHashMap<>(Map.of("promptBudgetProfile", "CORTEX_L1_COMPACT")))
                .build();

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(
                event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(),
                List.of());

        assertThat(request.getParameter("promptBudgetProfile", String.class))
                .isEqualTo(PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT.profileKey());
    }

    @Test
    @DisplayName("buildSecurityDecisionRequest should use configured layer1 default budget profile when no override exists")
    void buildSecurityDecisionRequest_shouldUseConfiguredLayer1DefaultBudgetProfile() {
        tieredStrategyProperties.getLayer1().setDefaultBudgetProfile("CORTEX_L1_INTERACTIVE_STRICT");
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-budget-profile-default-layer1")
                .metadata(new LinkedHashMap<>())
                .build();

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(
                event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(),
                List.of());

        assertThat(request.getParameter("promptBudgetProfile", String.class))
                .isEqualTo(PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT.profileKey());
    }

    @Test
    @DisplayName("buildSecurityDecisionRequest should use configured layer2 default budget profile for layer2 strategies")
    void buildSecurityDecisionRequest_shouldUseConfiguredLayer2DefaultBudgetProfile() {
        tieredStrategyProperties.getLayer2().setDefaultBudgetProfile("CORTEX_L2_EXPERT_STRICT");
        Layer2ConcreteStrategy layer2Strategy = new Layer2ConcreteStrategy(
                eventEnricher,
                promptTemplate,
                behaviorVectorService,
                unifiedVectorService,
                baselineLearningService,
                promptContextAuthorizationService,
                promptContextAuditForwardingService,
                tieredStrategyProperties
        );
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-budget-profile-default-layer2")
                .metadata(new LinkedHashMap<>())
                .build();

        SecurityDecisionRequest request = layer2Strategy.buildSecurityDecisionRequestForTest(
                event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(),
                List.of());

        assertThat(request.getParameter("promptBudgetProfile", String.class))
                .isEqualTo(PromptBudgetProfile.CORTEX_L2_EXPERT_STRICT.profileKey());
    }
    @Test
    @DisplayName("buildSecurityDecisionRequest should apply layer OpenAI runtime options for normal runtime decisions")
    void buildSecurityDecisionRequest_shouldApplyLayerOpenAiRuntimeOptionsForNormalRuntimeDecision() {
        tieredStrategyProperties.getLayer1().setOpenAiReasoningEffort("minimal");
        tieredStrategyProperties.getLayer1().setOpenAiVerbosity("low");
        tieredStrategyProperties.getLayer1().setMaxOutputTokens(256);
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-runtime-openai-options")
                .metadata(new LinkedHashMap<>())
                .build();

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(
                event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(),
                List.of());

        assertThat(request.getParameter("openAiReasoningEffort", String.class)).isEqualTo("minimal");
        assertThat(request.getParameter("openAiVerbosity", String.class)).isEqualTo("low");
        assertThat(request.getParameter("maxTokens", Integer.class)).isNull();
        assertThat(request.getParameter("platformSecurityDecisionMaxTokens", Integer.class)).isEqualTo(256);
    }

    /**
     * The layer's Anthropic thinking settings travel as platform parameters (always the mode and the allowance, the
     * budget and effort when set); the event's metadata cannot set them, and the call's own keys never travel.
     */
    @Test
    @DisplayName("The layer Anthropic thinking settings travel as platform parameters only")
    void theLayerAnthropicThinkingSettingsTravelAsPlatformParametersOnly() {
        Binder binder = new Binder(new MapConfigurationPropertySource(Map.of(
                "contexa.security.tiered.layer1.anthropic-thinking", "BUDGET",
                "contexa.security.tiered.layer1.anthropic-thinking-budget-tokens", "2048",
                "contexa.security.tiered.layer1.anthropic-thinking-allowance-tokens", "256")));
        binder.bind("contexa.security.tiered", Bindable.ofInstance(tieredStrategyProperties));
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-anthropic-thinking")
                .metadata(new LinkedHashMap<>(Map.of(
                        "platformAnthropicThinking", "OFF",
                        "platformAnthropicThinkingAllowanceTokens", 99999,
                        "platformAnthropicEffort", "MAX",
                        "anthropicThinking", "ADAPTIVE")))
                .build();
        SecurityEvent plainEvent = SecurityEvent.builder()
                .eventId("event-anthropic-thinking-default")
                .metadata(new LinkedHashMap<>())
                .build();

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(
                event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(),
                List.of());
        tieredStrategyProperties.setLayer1(new TieredStrategyProperties.Layer1());
        SecurityDecisionRequest defaults = strategy.buildSecurityDecisionRequestForTest(
                plainEvent,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(),
                List.of());

        assertThat(request.getParameter("platformAnthropicThinking", String.class)).isEqualTo("BUDGET");
        assertThat(request.getParameter("platformAnthropicThinkingBudgetTokens", Integer.class)).isEqualTo(2048);
        assertThat(request.getParameter("platformAnthropicThinkingAllowanceTokens", Integer.class)).isEqualTo(256);
        assertThat(request.getParameter("platformAnthropicEffort", String.class)).isNull();
        assertThat(request.getParameter("anthropicThinking", String.class)).isNull();
        assertThat(defaults.getParameter("platformAnthropicThinking", String.class)).isEqualTo("PROVIDER_DEFAULT");
        assertThat(defaults.getParameter("platformAnthropicThinkingAllowanceTokens", Integer.class)).isZero();
        assertThat(defaults.getParameter("platformAnthropicThinkingBudgetTokens", Integer.class)).isNull();
    }

    /** The Layer1 model call limit travels as a platform parameter to the provider call. */
    @Test
    @DisplayName("The layer one model call limit travels with the request")
    void theLayerOneModelCallLimitTravelsWithTheRequest() {
        tieredStrategyProperties.getLayer1().getTimeout().setLlmMs(1500);
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-call-limit")
                .metadata(new LinkedHashMap<>())
                .build();

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(
                event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(),
                List.of());

        assertThat(request.getParameter("platformSecurityDecisionCallTimeoutMs", Long.class)).isEqualTo(1500L);
    }

    /**
     * The former verification runtime keys are event text; they neither turn the layer OpenAI options off nor
     * travel into the request.
     */
    @Test
    @DisplayName("The former verification runtime keys neither skip the layer options nor reach the request")
    void theFormerVerificationRuntimeKeysNeitherSkipTheLayerOptionsNorReachTheRequest() {
        tieredStrategyProperties.getLayer1().setOpenAiReasoningEffort("minimal");
        tieredStrategyProperties.getLayer1().setOpenAiVerbosity("low");
        tieredStrategyProperties.getLayer1().setMaxOutputTokens(256);
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-former-verification-keys")
                .metadata(new LinkedHashMap<>(Map.of(
                        "officialVerificationPinnedModelId", "qwen3:8b",
                        "officialVerificationMaxTokens", 96,
                        "officialVerificationDecisionBoundaryMode", "OFFICIAL_VERIFICATION_RUNTIME")))
                .build();

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(
                event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(),
                List.of());

        assertThat(request.getParameter("openAiReasoningEffort", String.class)).isEqualTo("minimal");
        assertThat(request.getParameter("platformSecurityDecisionMaxTokens", Integer.class)).isEqualTo(256);
        assertThat(request.getParameter("officialVerificationPinnedModelId", String.class)).isNull();
        assertThat(request.getParameter("officialVerificationMaxTokens", Integer.class)).isNull();
        assertThat(request.getParameter("officialVerificationDecisionBoundaryMode", String.class)).isNull();
    }

    @Test
    @DisplayName("buildSecurityDecisionRequest should disable native structured output for explicitly disabled prompt profiles")
    void buildSecurityDecisionRequest_shouldDisableNativeStructuredOutputForDisabledProfile() {
        tieredStrategyProperties.getPromptRuntime()
                .setNativeStructuredOutputDisabledProfiles(List.of("CORTEX_L1_INTERACTIVE_STRICT"));
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-native-disabled-profile")
                .metadata(new LinkedHashMap<>(Map.of("promptBudgetProfile", "CORTEX_L1_COMPACT")))
                .build();

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(
                event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(),
                List.of());

        assertThat(request.getParameter("nativeStructuredOutputEnabled", Boolean.class)).isFalse();
        assertThat(request.getParameter("structuredOutputMode", String.class))
                .isEqualTo(StructuredOutputMode.VALIDATED_CONVERTER.name());
    }

    @Test
    @DisplayName("buildSecurityDecisionRequest should keep native structured output enabled for allowed prompt profiles")
    void buildSecurityDecisionRequest_shouldKeepNativeStructuredOutputEnabledForAllowedProfile() {
        tieredStrategyProperties.getPromptRuntime()
                .setNativeStructuredOutputDisabledProfiles(List.of("CORTEX_L2_EXPERT_STRICT"));
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-native-enabled-profile")
                .metadata(new LinkedHashMap<>(Map.of("promptBudgetProfile", "CORTEX_L1_INTERACTIVE_STRICT")))
                .build();

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(
                event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(),
                List.of());

        assertThat(request.getParameter("nativeStructuredOutputEnabled", Boolean.class)).isTrue();
        assertThat(request.getParameter("structuredOutputMode", String.class))
                .isIn(StructuredOutputMode.NATIVE_STRUCTURED.name(), StructuredOutputMode.VALIDATED_CONVERTER.name());
    }

    /** A request with native structured output asks the provider to enforce the output contract v5. */
    @Test
    @DisplayName("A request with native structured output carries the output contract schema")
    void aRequestWithNativeStructuredOutputCarriesTheOutputContractSchema() {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-w42-native")
                .metadata(new LinkedHashMap<>(Map.of("structuredOutputMode", StructuredOutputMode.NATIVE_STRUCTURED.name())))
                .build();
        when(promptTemplate.promptBundle(event)).thenReturn(SecurityDecisionPromptBundles.V1);

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(
                event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(),
                List.of());

        assertThat(request.getParameter(ExecutionContext.OUTPUT_SCHEMA, String.class))
                .isEqualTo(SecurityDecisionOutputContractV5.providerSchema());
    }

    /**
     * In a live deployment a security decision names no model (the request's model hint is ignored), so the
     * request is judged by the chat model the analysis will run on; an OpenAI model takes the output contract schema.
     */
    @Test
    @DisplayName("A request that names no model is judged by the chat model the analysis runs on")
    void aRequestThatNamesNoModelIsJudgedByTheChatModelTheAnalysisRunsOn() {
        strategy.setModelSelectionStrategy(() -> selecting(chatModel(OpenAiChatOptions.builder().model("gpt-6-luna").build())));
        SecurityEvent event = SecurityEvent.builder().eventId("event-w42-selected").metadata(new LinkedHashMap<>()).build();
        when(promptTemplate.promptBundle(event)).thenReturn(SecurityDecisionPromptBundles.V1);

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(), List.of());

        assertThat(request.getParameter("structuredOutputMode", String.class))
                .isEqualTo(StructuredOutputMode.NATIVE_STRUCTURED.name());
        assertThat(request.getParameter("structuredOutputProviderFamily", String.class)).isEqualTo("openai");
        assertThat(request.getParameter(ExecutionContext.OUTPUT_SCHEMA, String.class))
                .isEqualTo(SecurityDecisionOutputContractV5.providerSchema());
    }

    /**
     * A chat model whose options cannot carry a schema and a prompt profile with native structured output turned
     * off keep the schema in the system text (no provider schema).
     */
    @Test
    @DisplayName("A model without schema options or a profile without native output keeps the system text schema")
    void aModelWithoutSchemaOptionsOrAProfileWithoutNativeOutputKeepsTheSystemTextSchema() {
        SecurityEvent plain = SecurityEvent.builder().eventId("event-w42-plain").metadata(new LinkedHashMap<>()).build();
        when(promptTemplate.promptBundle(plain)).thenReturn(SecurityDecisionPromptBundles.V1);
        strategy.setModelSelectionStrategy(() -> selecting(chatModel(ChatOptions.builder().model("plain").build())));
        assertThat(nativeSchema(plain)).isNull();

        strategy.setModelSelectionStrategy(() -> selecting(chatModel(OpenAiChatOptions.builder().model("gpt-6-luna").build())));
        tieredStrategyProperties.getPromptRuntime().setNativeStructuredOutputEnabled(false);
        SecurityEvent off = SecurityEvent.builder().eventId("event-w42-off").metadata(new LinkedHashMap<>()).build();
        when(promptTemplate.promptBundle(off)).thenReturn(SecurityDecisionPromptBundles.V1);
        assertThat(nativeSchema(off)).isNull();
    }

    /** The event runs the one bundle with the version that makes the measured variant. */
    private void chooses(SecurityEvent event, MeasuredVariant variant) {
        when(promptTemplate.promptBundle(event)).thenReturn(SecurityDecisionPromptBundles.V1);
        when(promptTemplate.promptVersion(event)).thenReturn(variant.version());
    }

    private String nativeSchema(SecurityEvent event) {
        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(), List.of());
        assertThat(request.getParameter("structuredOutputMode", String.class)).as(event.getEventId())
                .isNotEqualTo(StructuredOutputMode.NATIVE_STRUCTURED.name());
        return request.getParameter(ExecutionContext.OUTPUT_SCHEMA, String.class);
    }

    private static ChatModel chatModel(ChatOptions defaults) {
        return new ChatModel() {
            @Override
            public ChatResponse call(Prompt prompt) {
                throw new UnsupportedOperationException("not called");
            }

            @Override
            public ChatOptions getOptions() {
                return defaults;
            }
        };
    }

    private static ModelSelectionStrategy selecting(ChatModel model) {
        return new ModelSelectionStrategy() {
            @Override
            public ChatModel selectModel(ExecutionContext context) {
                return model;
            }

            @Override
            public Set<String> getSupportedModels() {
                return Set.of();
            }

            @Override
            public boolean isModelAvailable(String modelName) {
                return true;
            }
        };
    }

    /** A security decision runs on its layer's tier and its model is selected on that tier. */
    @Test
    @DisplayName("A security decision runs on its layers tier")
    void aSecurityDecisionRunsOnItsLayersTier() {
        List<Integer> tiers = new ArrayList<>();
        ChatModel luna = chatModel(OpenAiChatOptions.builder().model("gpt-6-luna").build());
        strategy.setModelSelectionStrategy(() -> new ModelSelectionStrategy() {
            @Override
            public ChatModel selectModel(ExecutionContext context) {
                tiers.add(context.getTier());
                return luna;
            }

            @Override
            public Set<String> getSupportedModels() {
                return Set.of();
            }

            @Override
            public boolean isModelAvailable(String modelName) {
                return true;
            }
        });
        SecurityEvent event = SecurityEvent.builder().eventId("event-n-out-1-tier").metadata(new LinkedHashMap<>()).build();
        when(promptTemplate.promptBundle(event)).thenReturn(SecurityDecisionPromptBundles.V1);

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(), List.of());

        assertThat(request.getParameter("platformAnalysisTier", Integer.class)).isEqualTo(1);
        assertThat(tiers).containsExactly(1);
    }

    /**
     * Whether an agent sends the request for a person is the subject kind the event publisher recorded, for the call
     * and for the selection its options are made for alike; the model hint then names the agent model. A request that
     * states the platform's own marks changes nothing.
     */
    @Test
    @DisplayName("The subject kind the publisher recorded marks the request of an agent acting for a person")
    void theRecordedSubjectKindMarksTheRequestOfAnAgent() {
        Map<String, Boolean> expected = new LinkedHashMap<>();
        expected.put("DELEGATED_AGENT", true);
        expected.put("HUMAN_USER", false);
        expected.put("AUTONOMOUS_AGENT", false);
        expected.put("SERVICE_CLIENT", false);
        expected.put("CONSOLE_ADMIN", false);
        expected.put(null, false);
        ChatModel people = chatModel(OpenAiChatOptions.builder().model("people-model").build());
        ChatModel agents = chatModel(OpenAiChatOptions.builder().model("agents-model").build());
        List<Object> marks = new ArrayList<>();
        strategy.setModelSelectionStrategy(() -> new ModelSelectionStrategy() {
            @Override
            public ChatModel selectModel(ExecutionContext context) {
                Object mark = context.getMetadata().get(ExecutionContext.DELEGATED_AGENT_REQUEST);
                marks.add(mark);
                return Boolean.TRUE.equals(mark) ? agents : people;
            }

            @Override
            public Set<String> getSupportedModels() {
                return Set.of();
            }

            @Override
            public boolean isModelAvailable(String modelName) {
                return true;
            }
        });
        expected.forEach((kind, delegated) -> {
            Map<String, Object> metadata = new LinkedHashMap<>();
            metadata.put("executionSubjectKind", kind);
            metadata.put("agentId", "report-agent");
            metadata.put("platformDelegatedAgentRequest", !delegated);
            metadata.put(ExecutionContext.DELEGATED_AGENT_REQUEST, !delegated);
            SecurityEvent event = SecurityEvent.builder().eventId("event-agent-model-" + kind).userId("alice")
                    .metadata(metadata).build();
            when(promptTemplate.promptBundle(event)).thenReturn(SecurityDecisionPromptBundles.V1);
            marks.clear();

            SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(event,
                    new SecurityDecisionStandardPromptTemplate.SessionContext(),
                    new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(), List.of());

            assertThat(request.getParameter("platformDelegatedAgentRequest", Boolean.class)).as(kind).isEqualTo(delegated);
            assertThat(marks).as(kind).containsExactly(delegated ? Boolean.TRUE : null);
            assertThat(request.getParameter("promptEstimationModelHint", String.class)).as(kind)
                    .isEqualTo(delegated ? "agents-model" : "people-model");
        });
    }

    /**
     * The request names the model the analysis runs on as the prompt estimation hint,
     * selected once for the request.
     */
    @Test
    @DisplayName("The request names the model the analysis runs on for the prompt estimate")
    void theRequestNamesTheModelTheAnalysisRunsOnForThePromptEstimate() {
        List<Integer> tiers = new ArrayList<>();
        ChatModel luna = chatModel(OpenAiChatOptions.builder().model("gpt-6-luna").build());
        strategy.setModelSelectionStrategy(() -> new ModelSelectionStrategy() {
            @Override
            public ChatModel selectModel(ExecutionContext context) {
                tiers.add(context.getTier());
                return luna;
            }

            @Override
            public Set<String> getSupportedModels() {
                return Set.of();
            }

            @Override
            public boolean isModelAvailable(String modelName) {
                return true;
            }
        });
        SecurityEvent event = SecurityEvent.builder().eventId("event-w47-hint").metadata(new LinkedHashMap<>()).build();
        when(promptTemplate.promptBundle(event)).thenReturn(SecurityDecisionPromptBundles.V1);

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(), List.of());

        assertThat(request.getParameter("promptEstimationModelHint", String.class)).isEqualTo("gpt-6-luna");
        assertThat(tiers).hasSize(1);
    }

    /** The request carries the platform's determinism settings. */
    @Test
    @DisplayName("The request carries the platform determinism settings")
    void theRequestCarriesThePlatformDeterminismSettings() {
        SecurityEvent event = SecurityEvent.builder().eventId("event-w46-determinism").metadata(new LinkedHashMap<>()).build();

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(), List.of());

        assertThat(request.getParameter("platformDeterminismTemperature", Double.class)).isEqualTo(0.0d);
        assertThat(request.getParameter("platformDeterminismSeed", Integer.class)).isEqualTo(1);
    }

    /** A determinism setting left empty is not carried, and the request is still built. */
    @Test
    @DisplayName("A determinism setting left empty is not carried")
    void aDeterminismSettingLeftEmptyIsNotCarried() {
        tieredStrategyProperties.getDeterminism().setSeed(null);
        SecurityEvent event = SecurityEvent.builder().eventId("event-w46-no-seed").metadata(new LinkedHashMap<>()).build();

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(), List.of());

        assertThat(request.getParameter("platformDeterminismSeed", Integer.class)).isNull();
        assertThat(request.getParameter("platformDeterminismTemperature", Double.class)).isEqualTo(0.0d);
    }

    /** The request carries the minimum action mode and settings the response check enforces. */
    @Test
    @DisplayName("The request carries the minimum action mode and settings")
    void theRequestCarriesTheMinimumActionModeAndSettings() {
        MinimumActionRules.Settings settings = new MinimumActionRules.Settings(true, 3, "CRITICAL", false, true, "CHALLENGE");
        strategy.setMinimumActionSettings(settings, "ENFORCE");
        SecurityEvent event = SecurityEvent.builder().eventId("event-w45-params").metadata(new LinkedHashMap<>()).build();

        SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(),
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(), List.of());

        assertThat(request.getParameter("minimumActionMode", String.class)).isEqualTo("ENFORCE");
        assertThat(request.getParameter("minimumActionSettings", MinimumActionRules.Settings.class)).isEqualTo(settings);
    }

    /** Without native structured output the system text states the schema, and the request carries none. */
    @Test
    @DisplayName("A request without native structured output carries no schema")
    void aRequestWithoutNativeStructuredOutputCarriesNoSchema() {
        SecurityEvent converter = SecurityEvent.builder()
                .eventId("event-w42-converter")
                .metadata(new LinkedHashMap<>(Map.of("structuredOutputMode", StructuredOutputMode.VALIDATED_CONVERTER.name())))
                .build();
        when(promptTemplate.promptBundle(converter)).thenReturn(SecurityDecisionPromptBundles.V1);

        for (SecurityEvent event : List.of(converter)) {
            SecurityDecisionRequest request = strategy.buildSecurityDecisionRequestForTest(
                    event,
                    new SecurityDecisionStandardPromptTemplate.SessionContext(),
                    new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis(),
                    List.of());

            assertThat(request.getParameter(ExecutionContext.OUTPUT_SCHEMA, String.class)).as(event.getEventId()).isNull();
        }
    }

    /**
     * The similarity search of the similar cases runs beside the exact lookup; its failure is kept in the one audit
     * of both searches, whose requested count is both searches' (this store has no exact lookup either).
     */
    @Test
    @DisplayName("searchRelatedContextBase should capture prompt audit fallback when vector search fails")
    void searchRelatedContextBase_vectorFailure_capturesPromptAuditFallback() {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-vector-failure")
                .userId("admin")
                .sourceIp("192.168.1.100")
                .userAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
                .metadata(new LinkedHashMap<>(Map.of("requestId", "request-vector-failure")))
                .build();
        when(eventEnricher.getTargetResource(any(SecurityEvent.class))).thenReturn(Optional.of("/admin/api/security-test/sensitive/resource-001"));
        when(unifiedVectorService.searchSimilar(any(SearchRequest.class)))
                .thenThrow(new RuntimeException("Similarity search failed"));

        List<Document> result = strategy.callSearchRelatedContextBase(event, 3, 0.7d);

        assertThat(result).isEmpty();
        ArgumentCaptor<String> retrievalPurposeCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<AuthorizedPromptContext> promptContextCaptor = ArgumentCaptor.forClass(AuthorizedPromptContext.class);
        verify(promptContextAuditForwardingService, times(1))
                .capture(ArgumentMatchers.same(event), retrievalPurposeCaptor.capture(), promptContextCaptor.capture());
        assertThat(retrievalPurposeCaptor.getValue()).isEqualTo("security_investigation");
        assertThat(promptContextCaptor.getValue().documents()).isEmpty();
        assertThat(promptContextCaptor.getValue().requestedDocumentCount()).isEqualTo(3 + 3);
        assertThat(promptContextCaptor.getValue().deniedReasons())
                .contains("VECTOR_STORE_SEARCH_FAILED", "RuntimeException", "Similarity search failed",
                        "EXACT_PAST_RECORD_LOOKUP_UNAVAILABLE");
    }

    /** Both searches refuse an event without a user, and the one audit of both keeps the reason. */
    @Test
    @DisplayName("searchRelatedContextBase should capture prompt audit fallback when userId is missing")
    void searchRelatedContextBase_missingUserId_capturesPromptAuditFallback() {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-user-missing")
                .userId("unknown")
                .sourceIp("192.168.1.100")
                .userAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
                .metadata(new LinkedHashMap<>(Map.of("requestId", "request-user-missing")))
                .build();
        when(eventEnricher.getTargetResource(any(SecurityEvent.class))).thenReturn(Optional.of("/admin/api/security-test/sensitive/resource-001"));

        List<Document> result = strategy.callSearchRelatedContextBase(event, 2, 0.7d);

        assertThat(result).isEmpty();
        verify(unifiedVectorService, times(0)).searchSimilar(any(SearchRequest.class));
        ArgumentCaptor<String> retrievalPurposeCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<AuthorizedPromptContext> promptContextCaptor = ArgumentCaptor.forClass(AuthorizedPromptContext.class);
        verify(promptContextAuditForwardingService, times(1))
                .capture(ArgumentMatchers.same(event), retrievalPurposeCaptor.capture(), promptContextCaptor.capture());
        assertThat(retrievalPurposeCaptor.getValue()).isEqualTo("security_investigation");
        assertThat(promptContextCaptor.getValue().documents()).isEmpty();
        assertThat(promptContextCaptor.getValue().requestedDocumentCount()).isEqualTo(2 + 2);
        assertThat(promptContextCaptor.getValue().deniedReasons()).containsExactly("USER_ID_MISSING");
        verify(unifiedVectorService, never()).pastRecordQuery();
    }

    @Test
    @DisplayName("a tenant is not taken for the organization of the past-record search")
    void searchRelatedContextBase_tenantOnly_hasNoOrganization() {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-tenant-only")
                .userId("persona_tenant_only")
                .sourceIp("10.0.0.5")
                .userAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/148.0.0.0 Safari/537.36")
                .metadata(new LinkedHashMap<>(Map.of(
                        "tenantId", "demo",
                        "resourceId", "resource-001",
                        "httpMethod", "GET",
                        "authenticationType", "PASSWORD")))
                .build();
        when(eventEnricher.getTargetResource(any(SecurityEvent.class))).thenReturn(Optional.of("/api/resources/resource-001"));
        when(unifiedVectorService.searchSimilar(any(SearchRequest.class))).thenReturn(List.of());
        when(promptContextAuthorizationService.authorize(
                any(SecurityEvent.class),
                any(),
                ArgumentMatchers.<List<Document>>any()))
                .thenAnswer(invocation -> new AuthorizedPromptContext(
                        List.of(), 0, 0, 0, "security_investigation", List.of()));

        strategy.callSearchRelatedContextBase(event, 3, 0.7d);

        // The similarity search of the similar cases reads the baseline on its copy of the event.
        verify(baselineLearningService).describeBaselineMaturity(ArgumentMatchers.eq("persona_tenant_only"),
                ArgumentMatchers.isNull(), ArgumentMatchers.argThat(copy -> copy != null
                        && "event-tenant-only".equals(copy.getEventId())));
        verify(baselineLearningService, never()).describeBaselineMaturity(ArgumentMatchers.anyString(),
                ArgumentMatchers.eq("demo"), any());
    }

    /**
     * The similarity search of the similar cases falls back to the same user's baseline when its strict searches
     * find nothing; what it finds reaches the prompt as a similar case, and the event keeps the exact lookup's state.
     */
    @Test
    @DisplayName("searchRelatedContextBase should use same-user baseline fallback when strict RAG search returns zero")
    void searchRelatedContextBase_zeroStrictResults_usesSameUserBaselineFallback() {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-same-user-baseline-fallback")
                .userId("persona_fin_lead")
                .sourceIp("0:0:0:0:0:0:0:1")
                .userAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/148.0.0.0 Safari/537.36")
                .metadata(new LinkedHashMap<>(Map.of(
                        "organizationId", "demo-org",
                        "tenantId", "demo",
                        "resourceId", "resource-001",
                        "resourceType", "normal",
                        "httpMethod", "GET",
                        "authenticationType", "PASSWORD")))
                .build();
        when(eventEnricher.getTargetResource(any(SecurityEvent.class)))
                .thenReturn(Optional.of("/admin/api/enterprise/verification/runtime/probe/normal/resource-001"));
        when(baselineLearningService.describeBaselineMaturity(ArgumentMatchers.eq("persona_fin_lead"),
                ArgumentMatchers.eq("demo-org"), any()))
                .thenReturn(new BaselineLearningService.BaselineMaturitySnapshot(
                        true,
                        true,
                        true,
                        true,
                        true,
                        List.of("ACCESS_HOURS", "NETWORKS", "BROWSERS")));
        Document learnedContext = new Document(
                "User accessed demo baseline learning cycle=1 resource=normal auth=PASSWORD via GET from 10.10.0.20 using Chrome/120.",
                Map.of(
                        "userId", "persona_fin_lead",
                        "documentType", "behavior",
                        "retrievalPurpose", "security_investigation"));
        when(unifiedVectorService.searchSimilar(any(SearchRequest.class)))
                .thenAnswer(invocation -> {
                    SearchRequest req = invocation.getArgument(0);
                    // The user scope is the filter's; the query holds no user ID. Only the baseline
                    // fallback (threshold 0) finds the learned context, as the strict searches return zero.
                    if (req != null && req.getSimilarityThreshold() == 0.0d
                            && String.valueOf(req.getFilterExpression()).contains("persona_fin_lead")) {
                        return List.of(learnedContext);
                    }
                    return List.of();
                });
        when(promptContextAuthorizationService.authorize(
                any(SecurityEvent.class),
                any(),
                ArgumentMatchers.<List<Document>>any()))
                .thenAnswer(invocation -> {
                    List<Document> documents = invocation.getArgument(2);
                    return new AuthorizedPromptContext(
                            documents,
                            documents.size(),
                            documents.size(),
                            0,
                            "security_investigation",
                            List.of());
                });
        when(unifiedVectorService.pastRecordQuery()).thenReturn(new RecordingPastRecordQuery(List.of(), List.of()));

        List<Document> result = strategy.callSearchRelatedContextBase(event, 3, 0.7d);

        assertThat(result).singleElement().satisfies(document -> {
            assertThat(document.getText()).isEqualTo(learnedContext.getText());
            assertThat(document.getMetadata()).containsAllEntriesOf(learnedContext.getMetadata());
            assertThat(SimilarCases.isSimilarCase(document)).isTrue();
        });
        ArgumentCaptor<SearchRequest> searchRequestCaptor = ArgumentCaptor.forClass(SearchRequest.class);
        // The personal, broad and baseline searches, then the organization's supporting search and, as it finds
        // nothing in this user's scope, its supporting fallback. With the user ID in the query text the stub matched
        // the organization search too, so it ran four.
        verify(unifiedVectorService, times(5)).searchSimilar(searchRequestCaptor.capture());
        SearchRequest fallbackRequest = searchRequestCaptor.getAllValues().stream()
                .filter(req -> req.getSimilarityThreshold() == 0.0d)
                .findFirst()
                .orElseThrow(() -> new AssertionError("Could not find baseline fallback request with threshold 0.0"));
        assertThat(fallbackRequest.getQuery())
                .contains("purpose: security_investigation", "action: READ")
                .doesNotContain("persona_fin_lead")
                .doesNotContain("Chrome/148")
                .doesNotContain("/admin/api/enterprise/verification/runtime/probe/normal/resource-001");
        assertThat(fallbackRequest.getSimilarityThreshold()).isEqualTo(0.0d);
        assertThat(String.valueOf(fallbackRequest.getFilterExpression()))
                .contains("resourceId", "resource-001")
                .doesNotContain("/admin/api/enterprise/verification/runtime/probe/normal/resource-001");
        assertThat(event.getMetadata())
                .containsEntry("ragSearchMode", "EXACT_PAST_RECORD_LOOKUP")
                .containsEntry("ragRetrievalState", "ZERO_RESULTS")
                .containsEntry("relatedDocumentCount", 0);
    }

    @Test
    @DisplayName("The search queries hold no user or tenant ID, so two users' same request is the same query")
    void searchRelatedContextBase_queriesHoldNoUserOrTenantId() {
        when(eventEnricher.getTargetResource(any(SecurityEvent.class)))
                .thenReturn(Optional.of("/api/projects/GB-500/exports"));
        when(baselineLearningService.describeBaselineMaturity(any(), any(), any()))
                .thenReturn(new BaselineLearningService.BaselineMaturitySnapshot(true, true, true, true, true,
                        List.of("ACCESS_HOURS")));
        when(unifiedVectorService.searchSimilar(any(SearchRequest.class))).thenReturn(List.of());
        when(promptContextAuthorizationService.authorize(any(SecurityEvent.class), any(),
                ArgumentMatchers.<List<Document>>any()))
                .thenAnswer(invocation -> new AuthorizedPromptContext(
                        List.of(), 0, 0, 0, "security_investigation", List.of()));

        strategy.callSearchRelatedContextBase(sameRequestOf("user-one", "tenant-one"), 3, 0.7d);
        strategy.callSearchRelatedContextBase(sameRequestOf("user-two", "tenant-two"), 3, 0.7d);

        ArgumentCaptor<SearchRequest> requests = ArgumentCaptor.forClass(SearchRequest.class);
        verify(unifiedVectorService, atLeastOnce()).searchSimilar(requests.capture());
        List<String> queries = requests.getAllValues().stream().map(SearchRequest::getQuery).toList();
        assertThat(queries).isNotEmpty().hasSize(queries.size() / 2 * 2)
                .noneMatch(query -> query.contains("user-") || query.contains("tenant-"));
        // The personal, broad and baseline searches of one request run on the retrieval executor, so their order
        // within a request varies; the second request starts after the first one returned.
        assertThat(queries.subList(queries.size() / 2, queries.size()))
                .containsExactlyInAnyOrderElementsOf(queries.subList(0, queries.size() / 2));
        assertThat(requests.getAllValues().stream().map(request -> String.valueOf(request.getFilterExpression())))
                .anyMatch(filter -> filter.contains("user-one")).anyMatch(filter -> filter.contains("user-two"));
    }

    private static SecurityEvent sameRequestOf(String userId, String tenantId) {
        return SecurityEvent.builder()
                .eventId("event-" + userId)
                .userId(userId)
                .sourceIp("10.40.12.7")
                .userAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/140.0.0.0 Safari/537.36")
                .metadata(new LinkedHashMap<>(Map.of(
                        "organizationId", "demo-org",
                        "tenantId", tenantId,
                        "resourceId", "GB-500",
                        "resourceType", "project",
                        "httpMethod", "POST",
                        "authenticationType", "PASSWORD")))
                .build();
    }

    @Test
    @DisplayName("searchRelatedContextBase should name the request's action as the context gives it")
    void searchRelatedContextBase_namesTheActionTheContextGivesTheRequest() {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-export-action")
                .userId("persona_fin_lead")
                .metadata(new LinkedHashMap<>(Map.of(
                        "organizationId", "demo-org",
                        "tenantId", "demo",
                        "httpMethod", "POST",
                        "protectableMethod", "io.contexa.example.BusinessOperations.exportDocuments")))
                .build();
        when(eventEnricher.getTargetResource(any(SecurityEvent.class))).thenReturn(Optional.of("/api/projects/GB-500/exports"));
        when(unifiedVectorService.searchSimilar(any(SearchRequest.class))).thenReturn(List.of());
        when(promptContextAuthorizationService.authorize(
                any(SecurityEvent.class),
                any(),
                ArgumentMatchers.<List<Document>>any()))
                .thenAnswer(invocation -> {
                    List<Document> documents = invocation.getArgument(2);
                    return new AuthorizedPromptContext(
                            documents,
                            documents.size(),
                            documents.size(),
                            0,
                            "security_investigation",
                            List.of());
                });

        strategy.callSearchRelatedContextBase(event, 3, 0.7d);

        ArgumentCaptor<SearchRequest> searchRequestCaptor = ArgumentCaptor.forClass(SearchRequest.class);
        verify(unifiedVectorService, Mockito.atLeastOnce()).searchSimilar(searchRequestCaptor.capture());
        // A bulk export sent as a POST is searched as an export, the family stored with past decisions, not a write.
        assertThat(searchRequestCaptor.getAllValues()).extracting(SearchRequest::getQuery)
                .allSatisfy(query -> assertThat(query).doesNotContain("action: WRITE"))
                .anySatisfy(query -> assertThat(query).contains("action: EXPORT"));
    }

    @Test
    @DisplayName("searchRelatedContextBase should name the request's path family as the host's URL template")
    void searchRelatedContextBase_namesThePathFamilyAsTheHostsUrlTemplate() {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-export-path-family")
                .userId("persona_fin_lead")
                .metadata(new LinkedHashMap<>(Map.of(
                        "organizationId", "demo-org",
                        "tenantId", "demo",
                        "httpMethod", "POST",
                        "protectableResourceUrl", "/api/projects/{projectKey}/exports")))
                .build();
        when(eventEnricher.getTargetResource(any(SecurityEvent.class))).thenReturn(Optional.of("/api/projects/GB-500/exports"));
        when(unifiedVectorService.searchSimilar(any(SearchRequest.class))).thenReturn(List.of());
        when(promptContextAuthorizationService.authorize(
                any(SecurityEvent.class),
                any(),
                ArgumentMatchers.<List<Document>>any()))
                .thenAnswer(invocation -> {
                    List<Document> documents = invocation.getArgument(2);
                    return new AuthorizedPromptContext(
                            documents,
                            documents.size(),
                            documents.size(),
                            0,
                            "security_investigation",
                            List.of());
                });

        strategy.callSearchRelatedContextBase(event, 3, 0.7d);

        ArgumentCaptor<SearchRequest> searchRequestCaptor = ArgumentCaptor.forClass(SearchRequest.class);
        verify(unifiedVectorService, Mockito.atLeastOnce()).searchSimilar(searchRequestCaptor.capture());
        // Past records of any project's export match the query, as the stored records name the template.
        assertThat(searchRequestCaptor.getAllValues()).extracting(SearchRequest::getQuery)
                .allSatisfy(query -> assertThat(query).doesNotContain("pathFamily: /api/projects/GB-500"))
                .anySatisfy(query -> assertThat(query).contains("pathFamily: /api/projects/{projectKey}/exports"));
    }

    @Test
    @DisplayName("searchRelatedContextBase should never name a family hint's word as the request's class")
    void searchRelatedContextBase_neverNamesAFamilyHintAsTheClass() {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-release-class")
                .userId("persona_fin_lead")
                .metadata(new LinkedHashMap<>(Map.of(
                        "organizationId", "demo-org",
                        "tenantId", "demo",
                        "httpMethod", "GET",
                        "resourceFamily", "PUBLIC_RELEASES")))
                .build();
        when(eventEnricher.getTargetResource(any(SecurityEvent.class))).thenReturn(Optional.of("/api/releases/R-1"));
        when(unifiedVectorService.searchSimilar(any(SearchRequest.class))).thenReturn(List.of());
        when(promptContextAuthorizationService.authorize(
                any(SecurityEvent.class),
                any(),
                ArgumentMatchers.<List<Document>>any()))
                .thenAnswer(invocation -> {
                    List<Document> documents = invocation.getArgument(2);
                    return new AuthorizedPromptContext(
                            documents,
                            documents.size(),
                            documents.size(),
                            0,
                            "security_investigation",
                            List.of());
                });

        strategy.callSearchRelatedContextBase(event, 3, 0.7d);

        ArgumentCaptor<SearchRequest> searchRequestCaptor = ArgumentCaptor.forClass(SearchRequest.class);
        verify(unifiedVectorService, Mockito.atLeastOnce()).searchSimilar(searchRequestCaptor.capture());
        assertThat(searchRequestCaptor.getAllValues()).extracting(SearchRequest::getQuery)
                .allSatisfy(query -> assertThat(query).doesNotContain("resourceFamily: PUBLIC"));
    }

    @Test
    @DisplayName("enrichBehaviorAnalysisWithBaselineSupport should apply cohort seed runtime weight decision")
    void enrichBehaviorAnalysisWithBaselineSupport_appliesCohortSeedRuntimeWeightDecision() {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-cohort-seed-weight")
                .userId("user-123")
                .metadata(new LinkedHashMap<>())
                .build();
        SecurityDecisionStandardPromptTemplate.BehaviorAnalysis behaviorAnalysis =
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis();
        BaselineSeedSnapshot seedSnapshot = new BaselineSeedSnapshot(
                "tenant-a", true, true, true, "FINTECH_APAC_LARGE", "FINTECH", "APAC", 18, 420L,
                List.of(9, 10), List.of(1, 2), List.of("WINDOWS"), Map.of(), Map.of(), Map.of(),
                LocalDate.of(2026, 4, 8), LocalDateTime.of(2026, 4, 8, 12, 0));
        SaasBaselineSeedService baselineSeedService = Mockito.mock(SaasBaselineSeedService.class);
        BaselineLearningService.BaselineMaturitySnapshot maturity =
                new BaselineLearningService.BaselineMaturitySnapshot(
                true,
                true,
                true,
                true,
                true,
                List.of("ACCESS_HOURS", "OPERATING_SYSTEMS"));
        when(baselineLearningService.buildPromptBaselineEvidenceSnapshot("user-123", event))
                .thenReturn(new BaselineLearningService.PromptBaselineEvidence(
                        maturity, null, null, null, null));
        when(baselineSeedService.resolvePromptSeed(true, true))
                .thenReturn(new CohortSeedRuntimeWeightDecision(
                        seedSnapshot,
                        true,
                        0.15d,
                        CohortSeedRuntimeWeightState.DEGRADED_ESTABLISHED_BASELINES,
                        List.of("Both local baselines are established.", "Runtime weight 0.15 applies.")));
        strategy.enrichBehaviorAnalysisWithBaselineSupportForTest(behaviorAnalysis, event, baselineSeedService);
        assertThat(behaviorAnalysis.isCohortSeedApplied()).isTrue();
        assertThat(behaviorAnalysis.getCohortBaselineSeed()).isEqualTo(seedSnapshot);
        assertThat(behaviorAnalysis.getCohortSeedWeight()).isEqualTo(0.15d);
        assertThat(behaviorAnalysis.getCohortSeedWeightState()).isEqualTo("DEGRADED_ESTABLISHED_BASELINES");
        assertThat(behaviorAnalysis.getCohortSeedPolicyFacts())
                .containsExactly("Both local baselines are established.", "Runtime weight 0.15 applies.");
        assertThat(event.getMetadata())
                .containsEntry("baselineSeedApplied", true)
                .containsEntry("baselineSeedWeight", 0.15d)
                .containsEntry("baselineSeedWeightState", "DEGRADED_ESTABLISHED_BASELINES");
    }

    @Test
    @DisplayName("enrichBehaviorAnalysisWithBaselineSupport should not present a baseline browser as the session's previous device")
    void enrichBehaviorAnalysisWithBaselineSupport_baselineBrowserIsNotASessionDeviceChange() {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-session-device")
                .userId("user-123")
                .metadata(new LinkedHashMap<>())
                .build();
        SecurityDecisionStandardPromptTemplate.BehaviorAnalysis behaviorAnalysis =
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis();
        BaselineVector baseline = BaselineVector.builder()
                .userId("user-123")
                .normalUserAgents(new String[]{"Edge/140"})
                .updateCount(25L)
                .build();
        BaselineLearningService.BaselineMaturitySnapshot maturity =
                new BaselineLearningService.BaselineMaturitySnapshot(
                true,
                true,
                true,
                true,
                true,
                List.of("ACCESS_HOURS", "OPERATING_SYSTEMS"));
        when(baselineLearningService.buildPromptBaselineEvidenceSnapshot("user-123", event))
                .thenReturn(new BaselineLearningService.PromptBaselineEvidence(maturity, baseline, null, null, null));

        strategy.enrichBehaviorAnalysisWithBaselineSupportForTest(behaviorAnalysis, event,
                Mockito.mock(SaasBaselineSeedService.class));

        assertThat(behaviorAnalysis.getBaselineUserAgents()).containsExactly("Edge/140");
        assertThat(behaviorAnalysis.getPreviousUserAgentBrowser())
                .as("a browser of the baseline is not the previous device of this session")
                .isNull();
    }

    @Test
    @DisplayName("enrichBehaviorAnalysisWithBaselineSupport should fix the baselines it read, for the sealed evidence")
    void enrichBehaviorAnalysisWithBaselineSupport_fixesTheBaselinesItRead() {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-fixed-baselines")
                .userId("user-123")
                .metadata(new LinkedHashMap<>())
                .build();
        SecurityDecisionStandardPromptTemplate.BehaviorAnalysis behaviorAnalysis =
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis();
        // The baseline as the store keeps it: the in-memory store hands out this very object.
        BaselineVector kept = BaselineVector.builder()
                .userId("user-123")
                .normalIpRanges(new String[]{"10.1.0.0/16"})
                .updateCount(25L)
                .build();
        BaselineLearningService.BaselineMaturitySnapshot maturity =
                new BaselineLearningService.BaselineMaturitySnapshot(true, true, false, false, false, List.of());
        when(baselineLearningService.buildPromptBaselineEvidenceSnapshot("user-123", event))
                .thenReturn(new BaselineLearningService.PromptBaselineEvidence(maturity, kept, null, null, null));

        strategy.enrichBehaviorAnalysisWithBaselineSupportForTest(behaviorAnalysis, event, null);
        // The decision is enforced and learned from before its evidence is sealed: the kept baseline moves on.
        kept.getNormalIpRanges()[0] = "203.0.113.0/24";
        kept.setUpdateCount(26L);

        DecisionBaselines read = behaviorAnalysis.getDecisionBaselines();
        assertThat(read).as("the baselines the decision read are kept").isNotNull();
        assertThat(read.personal()).isNotSameAs(kept);
        assertThat(read.personal().getNormalIpRanges()).containsExactly("10.1.0.0/16");
        assertThat(read.personal().getUpdateCount()).isEqualTo(25L);
        assertThat(read.organization()).as("the decision found no organization baseline").isNull();
    }

    @Test
    @DisplayName("enrichBehaviorAnalysisWithBaselineSupport should set typed service unavailable evidence when baseline service is missing")
    void enrichBehaviorAnalysisWithBaselineSupport_missingService_setsTypedUnavailableEvidence() {
        ConcreteStrategy strategyWithoutBaselineService = new ConcreteStrategy(
                eventEnricher,
                promptTemplate,
                behaviorVectorService,
                unifiedVectorService,
                null,
                promptContextAuthorizationService,
                promptContextAuditForwardingService,
                tieredStrategyProperties
        );
        SecurityDecisionStandardPromptTemplate.BehaviorAnalysis behaviorAnalysis =
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis();
        SecurityEvent event = SecurityEvent.builder()
                .userId("alice")
                .metadata(new LinkedHashMap<>())
                .build();

        strategyWithoutBaselineService.enrichBehaviorAnalysisWithBaselineSupportForTest(behaviorAnalysis, event, null);

        assertThat(behaviorAnalysis.getPersonalBaselineEvidence()).isNotNull();
        assertThat(behaviorAnalysis.getPersonalBaselineEvidence().status())
                .isEqualTo(BaselineEvidenceStatus.SERVICE_UNAVAILABLE);
        assertThat(behaviorAnalysis.getSupportingBaselineEvidence()).isNotNull();
        assertThat(behaviorAnalysis.getSupportingBaselineEvidence().status())
                .isEqualTo(BaselineEvidenceStatus.SERVICE_UNAVAILABLE);
        assertThat(behaviorAnalysis.getDecisionBaselines())
                .as("no baseline was read, so none is kept for the sealed evidence")
                .isNull();
    }

    @Test
    @DisplayName("enrichBehaviorAnalysisWithBaselineSupport should set typed missing-user-id evidence when userId is absent")
    void enrichBehaviorAnalysisWithBaselineSupport_missingUserId_setsTypedMissingUserEvidence() {
        SecurityDecisionStandardPromptTemplate.BehaviorAnalysis behaviorAnalysis =
                new SecurityDecisionStandardPromptTemplate.BehaviorAnalysis();
        SecurityEvent event = SecurityEvent.builder()
                .metadata(new LinkedHashMap<>())
                .build();

        strategy.enrichBehaviorAnalysisWithBaselineSupportForTest(behaviorAnalysis, event, null);

        assertThat(behaviorAnalysis.getPersonalBaselineEvidence()).isNotNull();
        assertThat(behaviorAnalysis.getPersonalBaselineEvidence().status())
                .isEqualTo(BaselineEvidenceStatus.MISSING_USER_ID);
        assertThat(behaviorAnalysis.getSupportingBaselineEvidence()).isNotNull();
        assertThat(behaviorAnalysis.getSupportingBaselineEvidence().status())
                .isEqualTo(BaselineEvidenceStatus.MISSING_USER_ID);
    }

    /** The reason codes of the model response stay on the decision. */
    @Test
    @DisplayName("Apply security decision runtime telemetry should keep the reason codes")
    void applySecurityDecisionRuntimeTelemetry_shouldKeepTheReasonCodes() {
        SecurityDecision decision = SecurityDecision.builder().action(ZeroTrustAction.CHALLENGE).build();
        SecurityDecisionResponse response = new SecurityDecisionResponse();
        response.setReasonCodes(List.of(new SecurityDecisionOutputContract.Citation("DEVIATION_TIME", "F1")));

        strategy.applySecurityDecisionRuntimeTelemetryForTest(decision, response);

        assertThat(decision.getReasonCodes()).containsExactly(new SecurityDecisionOutputContract.Citation("DEVIATION_TIME", "F1"));
    }

    /** In observe mode a decision weaker than a minimum-action rule is recorded and kept as it is. */
    @Test
    @DisplayName("Apply minimum action rules records a weaker decision and keeps it")
    void applyMinimumActionRules_recordsAWeakerDecisionAndKeepsIt() {
        CanonicalSecurityContext canonical = CanonicalSecurityContext.builder()
                .resource(CanonicalSecurityContext.Resource.builder().resourceClass("SENSITIVE").actionFamily("READ").build())
                .decisionFacts(new DecisionFacts(List.of(), List.of(),
                        new PolicySatisfaction(false, null, List.of(), "no approval", List.of()), List.of()))
                .build();
        SecurityEvent allowEvent = SecurityEvent.builder()
                .metadata(new LinkedHashMap<>(Map.of("sealedEvidence.canonicalContext", canonical))).build();
        SecurityEvent challengeEvent = SecurityEvent.builder()
                .metadata(new LinkedHashMap<>(Map.of("sealedEvidence.canonicalContext", canonical))).build();
        SecurityDecision allow = SecurityDecision.builder().action(ZeroTrustAction.ALLOW).build();
        SecurityDecision challenge = SecurityDecision.builder().action(ZeroTrustAction.CHALLENGE).build();

        strategy.applyMinimumActionRulesForTest(allow, allowEvent);
        strategy.applyMinimumActionRulesForTest(challenge, challengeEvent);

        assertThat(allow.getAction()).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(allowEvent.getMetadata()).containsEntry("minimumActionMode", "OBSERVE")
                .containsEntry("minimumActionFindings", List.of(Map.of("rule", "P3_POLICY_NOT_SATISFIED",
                        "code", "MIN_P3_POLICY_NOT_SATISFIED", "requiredAction", "ESCALATE", "dimensions", List.of(),
                        "decidedAction", "ALLOW", "violated", true)));
        assertThat(challengeEvent.getMetadata()).containsEntry("minimumActionFindings", List.of(Map.of(
                "rule", "P3_POLICY_NOT_SATISFIED", "code", "MIN_P3_POLICY_NOT_SATISFIED", "requiredAction", "ESCALATE",
                "dimensions", List.of(), "decidedAction", "CHALLENGE", "violated", true)));
    }

    @Test
    @DisplayName("successful LLM telemetry should preserve the raw model reasoning")
    void applySecurityDecisionRuntimeTelemetry_shouldPreserveRawModelReasoning() {
        SecurityDecision decision = SecurityDecision.builder()
                .action(ZeroTrustAction.CHALLENGE)
                .reasoning("Raw model explanation.")
                .build();
        SecurityDecisionResponse response = new SecurityDecisionResponse();
        response.setFieldProvenance(Map.of("reasoning", "MODEL"));
        response.withMetadata("llmDecisionPresent", true);

        strategy.applySecurityDecisionRuntimeTelemetryForTest(decision, response);

        assertThat(decision.getLlmDecisionPresent()).isTrue();
        assertThat(decision.getTechnicalFallbackApplied()).isFalse();
        assertThat(decision.getLlmReasoning()).isEqualTo("Raw model explanation.");
    }

    @Test
    @DisplayName("A sentence the model's own prompt denies gives way to the facts it cited and stays beside them")
    void aSentenceThePromptDeniesGivesWayToTheFactsItCited() {
        SecurityDecision decision = SecurityDecision.builder()
                .action(ZeroTrustAction.ALLOW)
                .riskScore(0.1)
                .reasoning("The approval covers the export.")
                .build();
        SecurityDecisionResponse response = new SecurityDecisionResponse();
        response.setFieldProvenance(Map.of("reasoning", "MODEL"));
        response.withMetadata("llmDecisionPresent", true);
        SecurityDecisionReasonCheck check = new SecurityDecisionReasonCheck(
                List.of("it rests on an approval that does not cover the request"),
                List.of("[F3] Approval: APR-7; the host marks: ENDED"));
        response.withMetadata(SecurityDecisionReasonCheck.METADATA_KEY, check);

        strategy.applySecurityDecisionRuntimeTelemetryForTest(decision, response);

        assertThat(decision.getReasoning()).isEqualTo(check.shownReason());
        assertThat(decision.getLlmReasoning()).isEqualTo("The approval covers the export.");
        assertThat(decision.getFieldProvenance()).containsEntry("reasoning", "PLATFORM_CANONICAL");
        assertThat(decision.getAction()).as("the decision is the model's").isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(decision.getRiskScore()).isEqualTo(0.1);
        assertThat(decision.getTechnicalFallbackApplied()).isFalse();
    }

    /**
     * A response whose JSON broke but whose action was read is the model's decision, not a technical
     * fallback; the format defect stays in the telemetry.
     */
    @Test
    @DisplayName("A format only defect keeps the models decision")
    void aFormatOnlyDefectKeepsTheModelsDecision() {
        for (String category : List.of("MALFORMED_JSON", "TRUNCATED_JSON")) {
            SecurityDecision decision = SecurityDecision.builder()
                    .action(ZeroTrustAction.ALLOW)
                    .reasoning("Approved transfer within the usual scope.")
                    .build();
            SecurityDecisionResponse response = new SecurityDecisionResponse();
            response.withMetadata("llmDecisionPresent", true);
            response.withMetadata("rawExecutionSucceeded", true);
            response.withMetadata("securityDecisionParsingFallbackApplied", false);
            response.withMetadata("securityDecisionFallbackApplied", false);
            response.withMetadata("structuredOutputFailureCategory", category);
            response.withMetadata("securityDecisionParseFailureCategory", category);

            strategy.applySecurityDecisionRuntimeTelemetryForTest(decision, response);

            assertThat(decision.getLlmDecisionPresent()).as(category).isTrue();
            assertThat(decision.getTechnicalFallbackApplied()).as(category).isFalse();
            assertThat(decision.getTechnicalFallbackCategory()).as(category).isNull();
            assertThat(decision.getLlmReasoning()).as(category).isEqualTo("Approved transfer within the usual scope.");
        }
    }

    @Test
    @DisplayName("same-resource authorized RAG should produce the canonical ALLOW explanation")
    void applyCanonicalDecisionReasoning_shouldUseSameResourceAllowExplanation() {
        SecurityDecision decision = SecurityDecision.builder()
                .action(ZeroTrustAction.ALLOW)
                .reasoning("MFA verified in historical signals.")
                .llmDecisionPresent(true)
                .fieldProvenance(Map.of("reasoning", "MODEL"))
                .build();
        SecurityEvent event = SecurityEvent.builder()
                .metadata(exportMetadata("GB-500", Map.of(
                        "ragProjectedToFinalPrompt", true,
                        "personalBaselineEstablished", true)))
                .build();
        Document document = exportRecord("GB-500");
        chooses(event, MeasuredVariant.FALLBACK_EXACT);

        strategy.applyCanonicalDecisionReasoningForTest(decision, event, List.of(document));

        assertThat(decision.getReasoning())
                .isEqualTo("Authorization allows access, the personal baseline is established, "
                        + "and authorized RAG is relevant to the same resource.");
        assertThat(decision.getLlmReasoning()).isEqualTo("MFA verified in historical signals.");
        assertThat(decision.getFieldProvenance()).containsEntry("reasoning", "PLATFORM_CANONICAL");
    }

    /**
     * A version with the decision rules takes the canonical ALLOW explanation (the sentence the
     * response rules fix); a version without them keeps the model's explanation.
     */
    @Test
    @DisplayName("The canonical explanation is taken by a version with the decision rules only")
    void theCanonicalExplanationIsTakenByAVersionWithTheDecisionRulesOnly() {
        SecurityDecision fallback = SecurityDecision.builder().action(ZeroTrustAction.ALLOW)
                .reasoning("MFA verified in historical signals.").llmDecisionPresent(true)
                .fieldProvenance(Map.of("reasoning", "MODEL")).build();
        SecurityDecision record = SecurityDecision.builder().action(ZeroTrustAction.ALLOW)
                .reasoning("MFA verified in historical signals.").llmDecisionPresent(true)
                .fieldProvenance(Map.of("reasoning", "MODEL")).build();
        SecurityEvent fallbackEvent = SecurityEvent.builder().metadata(exportMetadata("GB-500", Map.of(
                "ragProjectedToFinalPrompt", true, "personalBaselineEstablished", true))).build();
        SecurityEvent recordEvent = SecurityEvent.builder().metadata(exportMetadata("GB-500", Map.of(
                "ragProjectedToFinalPrompt", true, "personalBaselineEstablished", true))).build();
        chooses(fallbackEvent, MeasuredVariant.FALLBACK_EXACT);
        chooses(recordEvent, MeasuredVariant.RECORD_EXACT);

        strategy.applyCanonicalDecisionReasoningForTest(fallback, fallbackEvent, List.of(exportRecord("GB-500")));
        strategy.applyCanonicalDecisionReasoningForTest(record, recordEvent, List.of(exportRecord("GB-500")));

        assertThat(fallback.getReasoning()).isEqualTo("Authorization allows access, the personal baseline is "
                + "established, and authorized RAG is relevant to the same resource.");
        assertThat(record.getReasoning()).isEqualTo("MFA verified in historical signals.");
    }

    /**
     * A v1.0 decision records the minimum action rules its conclusions meet, read from the conclusions the
     * context kept beside the records its prompt states.
     */
    @Test
    @DisplayName("A v1 decision records the minimum action rules of its conclusions")
    void aV1DecisionRecordsTheMinimumActionRulesOfItsConclusions() {
        DecisionFacts conclusions = new DecisionFacts(List.of(), List.of(),
                new PolicySatisfaction(false, null, List.of(), "no approval", List.of()), List.of());
        CanonicalSecurityContext canonical = CanonicalSecurityContext.builder()
                .resource(CanonicalSecurityContext.Resource.builder().resourceClass("SENSITIVE").actionFamily("READ").build())
                .decisionFacts(new DecisionFacts(List.of(), List.of(), null, List.of()))
                .conclusionFacts(conclusions)
                .build();
        SecurityEvent v1Event = SecurityEvent.builder()
                .metadata(new LinkedHashMap<>(Map.of("sealedEvidence.canonicalContext", canonical))).build();
        chooses(v1Event, MeasuredVariant.RECORD_EXACT);
        SecurityDecision v1 = SecurityDecision.builder().action(ZeroTrustAction.ALLOW).build();

        strategy.applyMinimumActionRulesForTest(v1, v1Event);

        assertThat(v1.getAction()).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(v1Event.getMetadata()).containsEntry("minimumActionFindings", List.of(Map.of(
                "rule", "P3_POLICY_NOT_SATISFIED", "code", "MIN_P3_POLICY_NOT_SATISFIED", "requiredAction", "ESCALATE",
                "dimensions", List.of(), "decidedAction", "ALLOW", "violated", true)));
    }

    @Test
    @DisplayName("same-resource authorized RAG must not invent an absent baseline")
    void applyCanonicalDecisionReasoning_shouldNotInventAbsentBaseline() {
        SecurityDecision decision = SecurityDecision.builder()
                .action(ZeroTrustAction.ALLOW)
                .reasoning("Model explanation.")
                .llmDecisionPresent(true)
                .fieldProvenance(Map.of("reasoning", "MODEL"))
                .build();
        SecurityEvent event = SecurityEvent.builder()
                .metadata(exportMetadata("GB-500", Map.of(
                        "ragProjectedToFinalPrompt", true,
                        "personalBaselineEstablished", false)))
                .build();
        Document document = exportRecord("GB-500");
        chooses(event, MeasuredVariant.FALLBACK_EXACT);

        strategy.applyCanonicalDecisionReasoningForTest(decision, event, List.of(document));

        assertThat(decision.getReasoning())
                .isEqualTo("Authorization allows access, and authorized RAG is relevant to the same resource.");
        assertThat(decision.getReasoning()).doesNotContain("baseline");
    }

    @Test
    @DisplayName("ALLOW without same-resource RAG states the baseline from the canonical facts, not the model")
    void applyCanonicalDecisionReasoning_shouldStateLimitedBaselineWithoutRag() {
        SecurityDecision decision = SecurityDecision.builder()
                .action(ZeroTrustAction.ALLOW)
                .reasoning("Authorization allows access, the personal baseline is established, "
                        + "and no concrete risk or verification requirement is present.")
                .llmDecisionPresent(true)
                .fieldProvenance(Map.of("reasoning", "MODEL"))
                .build();
        SecurityEvent event = SecurityEvent.builder()
                .metadata(new LinkedHashMap<>(Map.of("personalBaselineEstablished", false)))
                .build();
        chooses(event, MeasuredVariant.FALLBACK_EXACT);

        strategy.applyCanonicalDecisionReasoningForTest(decision, event, List.of());

        assertThat(decision.getReasoning()).isEqualTo("Authorization allows access with a limited baseline, "
                + "and no concrete risk or verification requirement is present.");
        assertThat(decision.getLlmReasoning()).contains("the personal baseline is established");
        assertThat(decision.getFieldProvenance()).containsEntry("reasoning", "PLATFORM_CANONICAL");
    }

    @Test
    @DisplayName("ALLOW without same-resource RAG keeps a model explanation that matches the facts")
    void applyCanonicalDecisionReasoning_shouldKeepModelExplanationWithoutRag() {
        SecurityDecision decision = SecurityDecision.builder()
                .action(ZeroTrustAction.ALLOW)
                .reasoning("Authorization allows access, the personal baseline is established, "
                        + "and no concrete risk or verification requirement is present.")
                .llmDecisionPresent(true)
                .fieldProvenance(Map.of("reasoning", "MODEL"))
                .build();
        SecurityEvent event = SecurityEvent.builder()
                .metadata(new LinkedHashMap<>(Map.of("personalBaselineEstablished", true)))
                .build();
        chooses(event, MeasuredVariant.FALLBACK_EXACT);

        strategy.applyCanonicalDecisionReasoningForTest(decision, event, List.of());

        assertThat(decision.getReasoning()).contains("the personal baseline is established");
        assertThat(decision.getFieldProvenance()).containsEntry("reasoning", "MODEL");
    }

    /** The product version keeps the model's reason; no fixed sentence replaces it. */
    @Test
    @DisplayName("Apply canonical decision reasoning keeps the reason of the product version")
    void applyCanonicalDecisionReasoning_keepsTheReasonOfTheProductVersion() {
        SecurityDecision decision = SecurityDecision.builder()
                .action(ZeroTrustAction.ALLOW)
                .reasoning("Same project exports as usual, and the assignment covers this target.")
                .llmDecisionPresent(true)
                .fieldProvenance(Map.of("reasoning", "MODEL"))
                .build();
        SecurityEvent event = SecurityEvent.builder()
                .metadata(exportMetadata("GB-500", Map.of(
                        "ragProjectedToFinalPrompt", true,
                        "personalBaselineEstablished", true)))
                .build();
        chooses(event, MeasuredVariant.RECORD_SIMILAR);

        strategy.applyCanonicalDecisionReasoningForTest(decision, event, List.of(exportRecord("GB-500")));

        assertThat(decision.getReasoning()).isEqualTo("Same project exports as usual, and the assignment covers this target.");
        assertThat(decision.getFieldProvenance()).containsEntry("reasoning", "MODEL");
    }

    @Test
    @DisplayName("records of the same method on another project are not same-resource RAG")
    void applyCanonicalDecisionReasoning_anotherProjectIsNotTheSameResource() {
        SecurityDecision decision = SecurityDecision.builder()
                .action(ZeroTrustAction.ALLOW)
                .reasoning("Authorization allows access, the personal baseline is established, "
                        + "and authorized RAG is relevant to the same resource.")
                .llmDecisionPresent(true)
                .fieldProvenance(Map.of("reasoning", "MODEL"))
                .build();
        SecurityEvent event = SecurityEvent.builder()
                .metadata(exportMetadata("GB-500", Map.of(
                        "ragProjectedToFinalPrompt", true,
                        "personalBaselineEstablished", true)))
                .build();
        chooses(event, MeasuredVariant.FALLBACK_EXACT);

        strategy.applyCanonicalDecisionReasoningForTest(decision, event, List.of(exportRecord("PLM-OPS")));

        // The model's same-resource claim is not true of these records; the rule-2 sentence replaces it.
        assertThat(decision.getReasoning()).isEqualTo("Authorization allows access, the personal baseline is established, "
                + "and no concrete risk or verification requirement is present.");
        assertThat(decision.getLlmReasoning()).contains("relevant to the same resource");
        assertThat(decision.getFieldProvenance()).containsEntry("reasoning", "PLATFORM_CANONICAL");
    }

    @Test
    @DisplayName("a same-resource claim without such records and without a baseline gets the limited sentence")
    void applyCanonicalDecisionReasoning_aSameResourceClaimWithoutRecordsOrBaseline() {
        SecurityDecision decision = SecurityDecision.builder()
                .action(ZeroTrustAction.ALLOW)
                .reasoning("Authorization allows access, and authorized RAG is relevant to the same resource.")
                .llmDecisionPresent(true)
                .fieldProvenance(Map.of("reasoning", "MODEL"))
                .build();
        SecurityEvent event = SecurityEvent.builder()
                .metadata(exportMetadata("GB-500", Map.of(
                        "ragProjectedToFinalPrompt", true,
                        "personalBaselineEstablished", false)))
                .build();
        chooses(event, MeasuredVariant.FALLBACK_EXACT);

        strategy.applyCanonicalDecisionReasoningForTest(decision, event,
                List.of(exportRecord("GB-500"), exportRecord("PLM-OPS")));

        assertThat(decision.getReasoning()).isEqualTo("Authorization allows access with a limited baseline, "
                + "and no concrete risk or verification requirement is present.");
    }

    @Test
    @DisplayName("past records leave out the current session, records held back from promotion and quarantined ones")
    void searchRelatedContextBase_leavesOutTheCurrentSessionAndHeldRecords() {
        SimpleVectorStore store = SimpleVectorStore.builder(new ConstantEmbeddingModel()).build();
        Document otherSession = behaviorRecord("other-session", Map.of("sessionId", stored("session-1")));
        Document noSession = behaviorRecord("no-session", Map.of());
        store.add(List.of(
                behaviorRecord("this-session", Map.of("sessionId", stored("session-7"))),
                otherSession,
                noSession,
                behaviorRecord("held", Map.of("sessionId", stored("session-2"), "learningState", "HELD")),
                behaviorRecord("quarantined", Map.of("sessionId", stored("session-3"), "learningState", "QUARANTINED"))));
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-session-7")
                .userId("adm-a")
                .sessionId("session-7")
                .metadata(new LinkedHashMap<>(Map.of(
                        "organizationId", "demo-org",
                        "resourceId", "ops#exportDocuments",
                        "httpMethod", "POST")))
                .build();
        when(eventEnricher.getTargetResource(any(SecurityEvent.class))).thenReturn(Optional.of("/api/projects/GB-500/exports"));
        // The store evaluates the very filter the strategy built.
        when(unifiedVectorService.searchSimilar(any(SearchRequest.class)))
                .thenAnswer(invocation -> store.similaritySearch((SearchRequest) invocation.getArgument(0)));
        when(promptContextAuthorizationService.authorize(
                any(SecurityEvent.class),
                any(),
                ArgumentMatchers.<List<Document>>any()))
                .thenAnswer(invocation -> {
                    List<Document> documents = invocation.getArgument(2);
                    return new AuthorizedPromptContext(
                            documents, documents.size(), documents.size(), 0, "security_investigation", List.of());
                });

        List<Document> result = strategy.callSearchRelatedContextBase(event, 5, 0.0d);

        assertThat(result).extracting(Document::getId).containsExactlyInAnyOrder("other-session", "no-session");
        ArgumentCaptor<SearchRequest> searches = ArgumentCaptor.forClass(SearchRequest.class);
        verify(unifiedVectorService, Mockito.atLeastOnce()).searchSimilar(searches.capture());
        // The personal searches leave out the session; the organization's supporting search already leaves out the user.
        assertThat(searches.getAllValues())
                .filteredOn(search -> String.valueOf(search.getFilterExpression()).contains("adm-a"))
                .isNotEmpty()
                .allSatisfy(search -> assertThat(String.valueOf(search.getFilterExpression()))
                        // NIN keeps a record without a session; a not-equal test would drop it in pgvector.
                        .contains("type=NIN, left=Key[key=sessionId], right=Value[value=[" + stored("session-7") + "]]"));
        assertThat(searches.getAllValues()).allSatisfy(search -> assertThat(String.valueOf(search.getFilterExpression()))
                .contains("learningState", "HELD", "QUARANTINED"));
    }

    @Test
    @DisplayName("past records written under the ids the session had before a step-up check are its own")
    void searchRelatedContextBase_leavesOutTheSessionsRecordsUnderItsEarlierIds() {
        SimpleVectorStore store = SimpleVectorStore.builder(new ConstantEmbeddingModel()).build();
        store.add(List.of(
                behaviorRecord("before-step-up", Map.of("sessionId", stored("session-6"))),
                behaviorRecord("this-session", Map.of("sessionId", stored("session-7"))),
                behaviorRecord("other-session", Map.of("sessionId", stored("session-1")))));
        strategy.previousIds.put("session-7", List.of("session-6"));
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-session-7-after-step-up")
                .userId("adm-a")
                .sessionId("session-7")
                .metadata(new LinkedHashMap<>(Map.of(
                        "organizationId", "demo-org",
                        "resourceId", "ops#exportDocuments",
                        "httpMethod", "POST")))
                .build();
        when(eventEnricher.getTargetResource(any(SecurityEvent.class))).thenReturn(Optional.of("/api/projects/GB-500/exports"));
        when(unifiedVectorService.searchSimilar(any(SearchRequest.class)))
                .thenAnswer(invocation -> store.similaritySearch((SearchRequest) invocation.getArgument(0)));
        when(promptContextAuthorizationService.authorize(
                any(SecurityEvent.class),
                any(),
                ArgumentMatchers.<List<Document>>any()))
                .thenAnswer(invocation -> {
                    List<Document> documents = invocation.getArgument(2);
                    return new AuthorizedPromptContext(
                            documents, documents.size(), documents.size(), 0, "security_investigation", List.of());
                });

        List<Document> result = strategy.callSearchRelatedContextBase(event, 5, 0.0d);

        assertThat(result).extracting(Document::getId).containsExactly("other-session");
        ArgumentCaptor<SearchRequest> searches = ArgumentCaptor.forClass(SearchRequest.class);
        verify(unifiedVectorService, Mockito.atLeastOnce()).searchSimilar(searches.capture());
        assertThat(searches.getAllValues())
                .filteredOn(search -> String.valueOf(search.getFilterExpression()).contains("adm-a"))
                .isNotEmpty()
                .allSatisfy(search -> assertThat(String.valueOf(search.getFilterExpression()))
                        .contains("type=NIN, left=Key[key=sessionId], right=Value[value=["
                                + stored("session-7") + ", " + stored("session-6") + "]]"));
    }

    @Test
    @DisplayName("a request without a session keeps every learned record of the user")
    void searchRelatedContextBase_withoutASessionLeavesOutOnlyHeldRecords() {
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-no-session")
                .userId("adm-a")
                .metadata(new LinkedHashMap<>(Map.of("organizationId", "demo-org", "httpMethod", "POST")))
                .build();
        when(eventEnricher.getTargetResource(any(SecurityEvent.class))).thenReturn(Optional.of("/api/projects/GB-500/exports"));
        when(unifiedVectorService.searchSimilar(any(SearchRequest.class))).thenReturn(List.of());

        strategy.callSearchRelatedContextBase(event, 5, 0.0d);

        ArgumentCaptor<SearchRequest> searches = ArgumentCaptor.forClass(SearchRequest.class);
        verify(unifiedVectorService, Mockito.atLeastOnce()).searchSimilar(searches.capture());
        assertThat(searches.getAllValues()).allSatisfy(search -> assertThat(String.valueOf(search.getFilterExpression()))
                .doesNotContain("sessionId")
                .contains("learningState", "HELD"));
    }

    private static Map<String, Object> exportMetadata(String project, Map<String, Object> extra) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("resourceId", "ops#exportDocuments");
        metadata.put("requestPath", "/api/projects/" + project + "/exports");
        metadata.put("protectableResourceUrl", "/api/projects/{projectKey}/exports");
        metadata.put("httpMethod", "POST");
        metadata.putAll(extra);
        return metadata;
    }

    private static Document exportRecord(String project) {
        return new Document("historical evidence", Map.of(
                "resourceId", "ops#exportDocuments",
                "requestPath", "/api/projects/" + project + "/exports",
                "pathFamily", "/api/projects/{projectKey}/exports",
                "httpMethod", "POST"));
    }

    /** How a record keeps a session. */
    private static String stored(String sessionId) {
        return RequestFactRedaction.sessionReference(sessionId);
    }

    private static Document behaviorRecord(String id, Map<String, Object> extra) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("documentType", "behavior");
        metadata.put("eventId", id);
        metadata.put("userId", "adm-a");
        metadata.put("retrievalPurpose", "security_investigation");
        metadata.put("resourceId", "ops#exportDocuments");
        metadata.putAll(extra);
        return Document.builder().id(id).text("User accessed /api/projects/PLM-OPS/exports via POST").metadata(metadata)
                .build();
    }

    /** Every text embeds to the same vector, so the store's filter alone decides what a search returns. */
    private static final class ConstantEmbeddingModel implements EmbeddingModel {

        @Override
        public EmbeddingResponse call(EmbeddingRequest request) {
            List<Embedding> embeddings = new ArrayList<>();
            for (int index = 0; index < request.getInstructions().size(); index++) {
                embeddings.add(new Embedding(new float[] {1f, 0f}, index));
            }
            return new EmbeddingResponse(embeddings);
        }

        @Override
        public float[] embed(Document document) {
            return new float[] {1f, 0f};
        }

        @Override
        public int dimensions() {
            return 2;
        }
    }

    // -- Concrete test implementation of the abstract class --

    private static final String EXPORTS = "/api/projects/{projectKey}/exports";
    private static final String GB500 = "/api/projects/GB-500/exports";

    /**
     * A version without the similar cases reads its past records by the exact lookup of the request's action
     * family, without a similarity search.
     */
    @Test
    @DisplayName("An exact version reads its past records by the exact lookup of its action family")
    void anExactVersionReadsItsPastRecordsByTheExactLookupOfItsActionFamily() {
        SecurityEvent event = exportEvent("event-w318-exact", true);
        chooses(event, MeasuredVariant.RECORD_EXACT);
        Document sameTarget = new Document("00000000-0000-0000-0000-000000000002", "record same target",
                Map.of("eventId", "e2", "requestPath", GB500, "pathFamily", EXPORTS, "actionFamily", "EXPORT"));
        Document otherTarget = new Document("00000000-0000-0000-0000-000000000003", "record other target",
                Map.of("eventId", "e3", "requestPath", "/api/projects/PLM-OPS/exports", "pathFamily", EXPORTS,
                        "actionFamily", "EXPORT"));
        RecordingPastRecordQuery query = new RecordingPastRecordQuery(List.of(
                new PastRecordGroup(EXPORTS, GB500, "POST", 2, LocalDateTime.of(2026, 10, 12, 11, 0)),
                new PastRecordGroup(EXPORTS, "/api/projects/PLM-OPS/exports", "POST", 1, LocalDateTime.of(2026, 10, 11, 9, 0))),
                List.of(sameTarget, otherTarget));
        when(unifiedVectorService.pastRecordQuery()).thenReturn(query);
        authorizeEveryDocument();

        List<Document> result = strategy.callSearchRelatedContextBase(event, 5, 0.5d);

        assertThat(result).containsExactly(sameTarget, otherTarget);
        verify(unifiedVectorService, never()).searchSimilar(any(SearchRequest.class));
        assertThat(query.scope).isEqualTo(new PastRecordScope("alice", "security_investigation", "EXPORT",
                List.of(stored("session-now"))));
        assertThat(query.firstPaths).containsExactly(GB500);
        assertThat(query.limit).isEqualTo(5);
        assertThat(event.getMetadata())
                .containsEntry("ragRetrievalState", "AVAILABLE")
                .containsEntry("ragSearchMode", "EXACT_PAST_RECORD_LOOKUP")
                .containsEntry("relatedDocumentCount", 2);
        assertThat(PastRecordCounts.fromMetadata(event.getMetadata().get("ragPastRecordCounts"))).isEqualTo(
                new PastRecordCounts("EXPORT", "POST " + EXPORTS, 2, LocalDateTime.of(2026, 10, 12, 11, 0), 1,
                        LocalDateTime.of(2026, 10, 11, 9, 0), 0, 3));
        // How the records were chosen goes with the event to the seal.
        @SuppressWarnings("unchecked")
        Map<String, Object> searchScope = (Map<String, Object>) event.getMetadata().get("ragSearchScope");
        assertThat(searchScope).containsEntry("userId", "alice")
                .containsEntry("retrievalPurpose", "security_investigation")
                .containsEntry("actionFamily", "EXPORT")
                .containsEntry("excludedSessionIds", List.of(stored("session-now")))
                .containsEntry("firstPaths", List.of(GB500))
                .containsEntry("limit", 5)
                .containsEntry("filters", RecordingPastRecordQuery.FILTERS)
                .containsEntry("order", RecordingPastRecordQuery.ORDER);
    }

    /**
     * One fact, one source: the candidates of an exact lookup are the records it counted, not the ones it read
     * up to its limit, so the state line and the counts state one number of past records.
     */
    @Test
    @DisplayName("The candidates of an exact lookup are the records it counted not the ones it read")
    void theCandidatesOfAnExactLookupAreTheRecordsItCountedNotTheOnesItRead() {
        SecurityEvent event = exportEvent("event-w319-candidates", true);
        chooses(event, MeasuredVariant.RECORD_EXACT);
        Document sameTarget = new Document("00000000-0000-0000-0000-000000000012", "record same target",
                Map.of("eventId", "e12", "requestPath", GB500, "pathFamily", EXPORTS, "actionFamily", "EXPORT"));
        Document otherTarget = new Document("00000000-0000-0000-0000-000000000013", "record other target",
                Map.of("eventId", "e13", "requestPath", "/api/projects/PLM-OPS/exports", "pathFamily", EXPORTS,
                        "actionFamily", "EXPORT"));
        RecordingPastRecordQuery query = new RecordingPastRecordQuery(List.of(
                new PastRecordGroup(EXPORTS, GB500, "POST", 1, LocalDateTime.of(2026, 10, 12, 11, 0)),
                new PastRecordGroup(EXPORTS, "/api/projects/PLM-OPS/exports", "POST", 14, LocalDateTime.of(2026, 10, 11, 9, 0))),
                List.of(sameTarget, otherTarget));
        when(unifiedVectorService.pastRecordQuery()).thenReturn(query);
        authorizeEveryDocument();

        strategy.callSearchRelatedContextBase(event, 2, 0.5d);

        assertThat(event.getMetadata())
                .containsEntry("relatedDocumentCount", 2)
                .containsEntry("ragCandidateDocumentCount", 15);
    }

    @Test
    @DisplayName("An exact version without an exact lookup says the past records were not retrieved")
    void anExactVersionWithoutAnExactLookupSaysThePastRecordsWereNotRetrieved() {
        SecurityEvent event = exportEvent("event-w318-unavailable", true);
        chooses(event, MeasuredVariant.RECORD_EXACT);
        when(unifiedVectorService.pastRecordQuery()).thenReturn(PastRecordQuery.unavailable());

        assertThat(strategy.callSearchRelatedContextBase(event, 5, 0.5d)).isEmpty();
        verify(unifiedVectorService, never()).searchSimilar(any(SearchRequest.class));
        assertThat(event.getMetadata())
                .containsEntry("ragRetrievalState", "UNAVAILABLE")
                .doesNotContainKey("ragPastRecordCounts");
    }

    @Test
    @DisplayName("An exact version without an action family is not looked up")
    void anExactVersionWithoutAnActionFamilyIsNotLookedUp() {
        SecurityEvent event = exportEvent("event-w318-no-action", false);
        chooses(event, MeasuredVariant.RECORD_EXACT);
        RecordingPastRecordQuery query = new RecordingPastRecordQuery(List.of(), List.of());
        when(unifiedVectorService.pastRecordQuery()).thenReturn(query);

        assertThat(strategy.callSearchRelatedContextBase(event, 5, 0.5d)).isEmpty();
        assertThat(query.scope).isNull();
        verify(unifiedVectorService, never()).searchSimilar(any(SearchRequest.class));
        assertThat(event.getMetadata())
                .containsEntry("ragRetrievalState", "NOT_REQUESTED")
                .containsEntry("ragAbsenceReason", "ACTION_FAMILY_UNKNOWN");
    }

    /**
     * v1.0: a version with the similar cases adds the similarity search beside the exact lookup. The event's state
     * stays the exact lookup's, the similar cases it did not find come marked, and one audit holds every document.
     */
    @Test
    @DisplayName("A v1 similar case request adds the similarity search beside the exact lookup")
    void aV1SimilarCaseRequestAddsTheSimilaritySearchBesideTheExactLookup() {
        SecurityEvent event = exportEvent("event-v1-similar", true);
        when(promptTemplate.promptBundle(any(SecurityEvent.class)))
                .thenReturn(SecurityDecisionPromptBundles.V1);
        Document sameTarget = new Document("00000000-0000-0000-0000-000000000051", "record same target",
                Map.of("eventId", "e51", "requestPath", GB500, "pathFamily", EXPORTS, "actionFamily", "EXPORT"));
        Document similar = new Document("00000000-0000-0000-0000-000000000052", "record of a similar request",
                Map.of("eventId", "e52", "requestPath", "/api/reports/R-7/downloads", "actionFamily", "EXPORT"));
        when(unifiedVectorService.pastRecordQuery()).thenReturn(new RecordingPastRecordQuery(List.of(
                new PastRecordGroup(EXPORTS, GB500, "POST", 1, LocalDateTime.of(2026, 10, 12, 11, 0))),
                List.of(sameTarget)));
        when(unifiedVectorService.searchSimilar(any(SearchRequest.class))).thenReturn(List.of(similar, sameTarget));
        authorizeEveryDocument();

        List<Document> result = strategy.callSearchRelatedContextBase(event, 5, 0.5d);

        assertThat(result).extracting(Document::getId).containsExactly(sameTarget.getId(), similar.getId());
        assertThat(SimilarCases.isSimilarCase(result.get(0))).isFalse();
        assertThat(SimilarCases.isSimilarCase(result.get(1))).isTrue();
        assertThat(event.getMetadata())
                .containsEntry("ragSearchMode", "EXACT_PAST_RECORD_LOOKUP")
                .containsEntry("ragRetrievalState", "AVAILABLE")
                .containsEntry("relatedDocumentCount", 1);
        ArgumentCaptor<AuthorizedPromptContext> audited = ArgumentCaptor.forClass(AuthorizedPromptContext.class);
        verify(promptContextAuditForwardingService, times(1))
                .capture(ArgumentMatchers.same(event), any(), audited.capture());
        assertThat(audited.getValue().documents()).extracting(Document::getId)
                .containsExactly(sameTarget.getId(), similar.getId());
    }

    @Test
    @DisplayName("A v1 exact request reads only the exact lookup")
    void aV1ExactRequestReadsOnlyTheExactLookup() {
        SecurityEvent event = exportEvent("event-v1-exact", true);
        when(promptTemplate.promptBundle(any(SecurityEvent.class))).thenReturn(SecurityDecisionPromptBundles.V1);
        when(promptTemplate.promptVersion(any(SecurityEvent.class))).thenReturn(MeasuredVariant.FALLBACK_EXACT.version());
        RecordingPastRecordQuery query = new RecordingPastRecordQuery(List.of(), List.of());
        when(unifiedVectorService.pastRecordQuery()).thenReturn(query);

        strategy.callSearchRelatedContextBase(event, 5, 0.5d);

        assertThat(query.scope).isNotNull();
        verify(unifiedVectorService, never()).searchSimilar(any(SearchRequest.class));
    }

    @Test
    @DisplayName("A failed similar case search leaves the exact records and one audit")
    void aFailedSimilarCaseSearchLeavesTheExactRecordsAndOneAudit() {
        SecurityEvent event = exportEvent("event-v1-similar-failed", true);
        when(promptTemplate.promptBundle(any(SecurityEvent.class))).thenReturn(SecurityDecisionPromptBundles.V1);
        Document sameTarget = new Document("00000000-0000-0000-0000-000000000061", "record same target",
                Map.of("eventId", "e61", "requestPath", GB500, "pathFamily", EXPORTS, "actionFamily", "EXPORT"));
        when(unifiedVectorService.pastRecordQuery()).thenReturn(new RecordingPastRecordQuery(List.of(
                new PastRecordGroup(EXPORTS, GB500, "POST", 1, LocalDateTime.of(2026, 10, 12, 11, 0))),
                List.of(sameTarget)));
        when(unifiedVectorService.searchSimilar(any(SearchRequest.class)))
                .thenThrow(new RuntimeException("Similarity search failed"));
        authorizeEveryDocument();

        List<Document> result = strategy.callSearchRelatedContextBase(event, 5, 0.5d);

        assertThat(result).extracting(Document::getId).containsExactly(sameTarget.getId());
        assertThat(event.getMetadata()).containsEntry("ragRetrievalState", "AVAILABLE")
                .containsEntry("relatedDocumentCount", 1);
        ArgumentCaptor<AuthorizedPromptContext> audited = ArgumentCaptor.forClass(AuthorizedPromptContext.class);
        verify(promptContextAuditForwardingService, times(1))
                .capture(ArgumentMatchers.same(event), any(), audited.capture());
        assertThat(audited.getValue().documents()).extracting(Document::getId).containsExactly(sameTarget.getId());
        assertThat(audited.getValue().deniedReasons()).contains("VECTOR_STORE_SEARCH_FAILED");
    }

    @Test
    @DisplayName("the exact lookup leaves the user's recent decisions that did not allow on the event")
    void theRecentDecisionsThatDidNotAllowAreLeftForThePastRecordsBlock() {
        SecurityEvent event = exportEvent("event-w54-denied", true);
        event.setTimestamp(Instant.parse("2026-10-14T03:17:00Z"));
        chooses(event, MeasuredVariant.RECORD_EXACT);
        Document challenged = new Document("00000000-0000-0000-0000-000000000041", "record denied",
                Map.of("eventId", "e41", "documentType", "suspicious", "requestPath", GB500, "pathFamily", EXPORTS,
                        "actionFamily", "EXPORT", "action", "CHALLENGE", "timestamp", "2026-10-12T03:17:00"));
        RecordingPastRecordQuery query = new RecordingPastRecordQuery(List.of(), List.of());
        query.denied = List.of(challenged);
        when(unifiedVectorService.pastRecordQuery()).thenReturn(query);
        authorizeEveryDocument();

        strategy.callSearchRelatedContextBase(event, 5, 0.5d);

        assertThat(query.deniedLimit).isEqualTo(PastDeniedDecisions.LIMIT);
        assertThat(query.deniedSince).isEqualTo(event.getLocalTimestamp().minusDays(PastDeniedDecisions.WINDOW_DAYS));
        assertThat(PastDeniedDecisions.fromMetadata(event.getMetadata().get(PastDeniedDecisions.EVENT_METADATA_KEY)))
                .isEqualTo(PastDeniedDecisions.of(List.of(challenged)));
    }

    private static SecurityEvent exportEvent(String eventId, boolean withAction) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("requestPath", withAction ? GB500 : "/x/y");
        if (withAction) {
            metadata.put("resourceUrlTemplate", EXPORTS);
            metadata.put("httpMethod", "POST");
            metadata.put("actionFamily", "EXPORT");
            metadata.put("resourceId", "ops#exportDocuments");
        }
        return SecurityEvent.builder()
                .eventId(eventId)
                .userId("alice")
                .sessionId("session-now")
                .metadata(metadata)
                .build();
    }

    private void authorizeEveryDocument() {
        when(promptContextAuthorizationService.authorize(
                any(SecurityEvent.class),
                any(),
                ArgumentMatchers.<List<Document>>any()))
                .thenAnswer(invocation -> {
                    List<Document> documents = invocation.getArgument(2);
                    return new AuthorizedPromptContext(documents, documents.size(), documents.size(), 0,
                            "security_investigation", List.of());
                });
    }

    /** A past record query that keeps what it was asked. */
    /**
     * An agent's request reads the records of its own subject and tenant, and its recent denied
     * records pass the document authorization the records shown pass.
     */
    @Test
    @DisplayName("An agents request reads its own records of its tenant and its denied records pass the authorization")
    void anAgentsRequestReadsItsOwnRecordsOfItsTenantAndItsDeniedRecordsPassTheAuthorization() {
        SecurityEvent event = exportEvent("event-a32", true);
        event.addMetadata("tenantId", "t-1");
        event.addMetadata("organizationId", "org-1");
        event.addMetadata("executionSubjectKind", "DELEGATED_AGENT");
        event.addMetadata("agentId", "report-agent");
        chooses(event, MeasuredVariant.RECORD_EXACT);
        Document kept = new Document("00000000-0000-0000-0000-000000000021", "denied",
                Map.of("eventId", "d1", "documentType", "threat", "action", "BLOCK", "requestPath", GB500,
                        "timestamp", "2026-10-12T10:00:00"));
        Document otherTenant = new Document("00000000-0000-0000-0000-000000000022", "denied elsewhere",
                Map.of("eventId", "d2", "documentType", "threat", "action", "BLOCK", "requestPath", GB500,
                        "timestamp", "2026-10-12T09:00:00", "tenantId", "t-2"));
        RecordingPastRecordQuery query = new RecordingPastRecordQuery(List.of(), List.of());
        query.denied = List.of(kept, otherTenant);
        when(unifiedVectorService.pastRecordQuery()).thenReturn(query);
        when(promptContextAuthorizationService.authorize(
                any(SecurityEvent.class),
                any(),
                ArgumentMatchers.<List<Document>>any()))
                .thenAnswer(invocation -> {
                    List<Document> documents = invocation.getArgument(2);
                    List<Document> allowed = documents.stream()
                            .filter(document -> !"t-2".equals(document.getMetadata().get("tenantId"))).toList();
                    return new AuthorizedPromptContext(allowed, documents.size(), allowed.size(),
                            documents.size() - allowed.size(), "security_investigation", List.of());
                });

        strategy.callSearchRelatedContextBase(event, 5, 0.5d);

        assertThat(query.scope).isEqualTo(new PastRecordScope("alice", "security_investigation", "EXPORT",
                List.of(stored("session-now")), "t-1", "org-1", "report-agent"));
        assertThat(PastDeniedDecisions.fromMetadata(event.getMetadata().get(PastDeniedDecisions.EVENT_METADATA_KEY))
                .entries()).hasSize(1);
        @SuppressWarnings("unchecked")
        Map<String, Object> searchScope = (Map<String, Object>) event.getMetadata().get("ragSearchScope");
        assertThat(searchScope).containsEntry("tenantId", "t-1").containsEntry("organizationId", "org-1")
                .containsEntry("agentId", "report-agent");
    }

    /**
     * A decision record is written with the organisation named by organizationId or orgId (SecurityDecisionPostProcessor),
     * so the next request must name its organisation from every key the record can be written with, or a host that sends orgId
     * alone never finds the records it wrote.
     */
    @Test
    @DisplayName("A request names its organisation from every key a record is written with")
    void aRequestNamesItsOrganisationFromEveryKeyARecordIsWrittenWith() {
        for (String key : List.of("organizationId", "organization_id", "orgId")) {
            SecurityEvent event = exportEvent("event-org-" + key, true);
            event.addMetadata(key, "org-1");
            chooses(event, MeasuredVariant.RECORD_EXACT);
            RecordingPastRecordQuery query = new RecordingPastRecordQuery(List.of(), List.of());
            when(unifiedVectorService.pastRecordQuery()).thenReturn(query);
            authorizeEveryDocument();

            strategy.callSearchRelatedContextBase(event, 5, 0.5d);

            assertThat(query.scope).as("the scope read for a request that names its organisation by " + key).isNotNull();
            assertThat(query.scope.organizationId()).as("organisation read from " + key).isEqualTo("org-1");
        }
    }

    private static final class RecordingPastRecordQuery implements PastRecordQuery {

        private static final List<String> FILTERS = List.of("userId == scope.userId");
        private static final List<String> ORDER = List.of("timestamp desc");

        private final List<PastRecordGroup> groups;
        private final List<Document> records;
        private PastRecordScope scope;
        private List<String> firstPaths;
        private int limit;
        private List<Document> denied = List.of();
        private LocalDateTime deniedSince;
        private int deniedLimit;

        private RecordingPastRecordQuery(List<PastRecordGroup> groups, List<Document> records) {
            this.groups = groups;
            this.records = records;
        }

        @Override
        public boolean available() {
            return true;
        }

        @Override
        public List<PastRecordGroup> groups(PastRecordScope scope) {
            this.scope = scope;
            return groups;
        }

        @Override
        public List<Document> records(PastRecordScope scope, List<String> firstPaths, int limit) {
            this.firstPaths = firstPaths;
            this.limit = limit;
            return records;
        }

        @Override
        public List<Document> deniedDecisions(PastRecordScope scope, LocalDateTime since, int limit) {
            this.deniedSince = since;
            this.deniedLimit = limit;
            return denied;
        }

        @Override
        public List<String> filters() {
            return FILTERS;
        }

        @Override
        public List<String> order() {
            return ORDER;
        }
    }

    private static class ConcreteStrategy extends AbstractTieredStrategy {

        ConcreteStrategy(SecurityEventEnricher eventEnricher,
                         SecurityDecisionStandardPromptTemplate promptTemplate,
                         BehaviorVectorService behaviorVectorService,
                         UnifiedVectorService unifiedVectorService,
                         BaselineLearningService baselineLearningService,
                         PromptContextAuthorizationService promptContextAuthorizationService,
                         PromptContextAuditForwardingService promptContextAuditForwardingService,
                         TieredStrategyProperties tieredStrategyProperties) {
            super(eventEnricher, promptTemplate,
                    behaviorVectorService, unifiedVectorService,
                    baselineLearningService,
                    promptContextAuthorizationService,
                    promptContextAuditForwardingService,
                    tieredStrategyProperties);
        }

        /** The ids a session had before its id was replaced, as a context store would give them. */
        final Map<String, List<String>> previousIds = new HashMap<>();

        @Override
        protected List<String> previousSessionIds(String sessionId) {
            // The context store keeps the ids; a record keeps their references.
            return previousIds.getOrDefault(sessionId, List.of());
        }

        @Override
        protected String getLayerName() {
            return "TestLayer";
        }

        @Override
        public ThreatAssessment evaluate(SecurityEvent event) {
            return null;
        }

        // Expose protected methods for testing
        SecurityResponse callParseJsonResponse(String json) {
            return parseJsonResponse(json);
        }

        SecurityResponse callValidateAndFixResponse(SecurityResponse response) {
            return validateAndFixResponse(response);
        }

        SecurityResponse callCreateDefaultResponse() {
            return createDefaultResponse();
        }

        String getContextRetrievalPurposeForTest() {
            return getContextRetrievalPurpose();
        }

        ZeroTrustAction callMapStringToAction(String action) {
            return mapStringToAction(action);
        }

        void capturePromptRuntimeTelemetryForTest(SecurityEvent event, SecurityDecisionResponse response) {
            capturePromptRuntimeTelemetry(event, response);
        }

        void applyMinimumActionRulesForTest(SecurityDecision decision, SecurityEvent event) {
            applyMinimumActionRules(decision, event);
        }

        void applySecurityDecisionRuntimeTelemetryForTest(
                SecurityDecision decision,
                SecurityDecisionResponse response) {
            applySecurityDecisionRuntimeTelemetry(decision, response);
        }

        void applyCanonicalDecisionReasoningForTest(
                SecurityDecision decision,
                SecurityEvent event,
                List<Document> relatedDocuments) {
            applyCanonicalDecisionReasoning(decision, event, relatedDocuments);
        }

        void clearPromptRuntimeTelemetryForTest(SecurityEvent event) {
            clearPromptRuntimeTelemetry(event);
        }

        List<Document> callSearchRelatedContextBase(SecurityEvent event, int topK, double similarityThreshold) {
            return searchRelatedContextBase(event, topK, similarityThreshold);
        }
        void enrichBehaviorAnalysisWithBaselineSupportForTest(
                SecurityDecisionStandardPromptTemplate.BehaviorAnalysis context,
                SecurityEvent event,
                SaasBaselineSeedService baselineSeedService) {
            enrichBehaviorAnalysisWithBaselineSupport(context, event, baselineSeedService);
        }
        SecurityDecisionRequest buildSecurityDecisionRequestForTest(
                SecurityEvent event,
                SecurityDecisionStandardPromptTemplate.SessionContext sessionContext,
                SecurityDecisionStandardPromptTemplate.BehaviorAnalysis behaviorAnalysis,
                List<Document> relatedDocuments) {
            return buildSecurityDecisionRequest(event, sessionContext, behaviorAnalysis, relatedDocuments);
        }
    }

    private static class Layer2ConcreteStrategy extends ConcreteStrategy {

        Layer2ConcreteStrategy(SecurityEventEnricher eventEnricher,
                               SecurityDecisionStandardPromptTemplate promptTemplate,
                               BehaviorVectorService behaviorVectorService,
                               UnifiedVectorService unifiedVectorService,
                               BaselineLearningService baselineLearningService,
                               PromptContextAuthorizationService promptContextAuthorizationService,
                               PromptContextAuditForwardingService promptContextAuditForwardingService,
                               TieredStrategyProperties tieredStrategyProperties) {
            super(eventEnricher,
                    promptTemplate,
                    behaviorVectorService,
                    unifiedVectorService,
                    baselineLearningService,
                    promptContextAuthorizationService,
                    promptContextAuditForwardingService,
                    tieredStrategyProperties);
        }

        @Override
        protected String getLayerName() {
            return "Layer2-Test";
        }
    }

    @Test
    @DisplayName("searchRelatedContextBase asks a margin more and keeps the same past records whatever order the store returns")
    void searchRelatedContextBase_ranksPastRecordsByFixedKeysWithAMargin() {
        List<Document> stored = new ArrayList<>();
        for (int index = 1; index <= 6; index++) {
            stored.add(Document.builder()
                    .id("doc-" + index)
                    .text("User accessed record " + index)
                    .metadata(Map.of("userId", "persona_fin_lead", "documentType", "behavior",
                            "eventId", "event-" + index, "timestamp", "2026-09-24T09:00"))
                    .score(0.80)
                    .build());
        }
        List<Document> reversed = new ArrayList<>(stored);
        Collections.reverse(reversed);
        AtomicBoolean firstRun = new AtomicBoolean(true);
        when(unifiedVectorService.searchSimilar(any(SearchRequest.class)))
                .thenAnswer(invocation -> firstRun.get() ? stored : reversed);
        when(baselineLearningService.describeBaselineMaturity(any(), any(), any()))
                .thenReturn(new BaselineLearningService.BaselineMaturitySnapshot(
                        true, true, true, true, true, List.of("ACCESS_HOURS")));
        when(promptContextAuthorizationService.authorize(
                any(SecurityEvent.class),
                any(),
                ArgumentMatchers.<List<Document>>any()))
                .thenAnswer(invocation -> {
                    List<Document> documents = invocation.getArgument(2);
                    return new AuthorizedPromptContext(documents, documents.size(), documents.size(), 0,
                            "security_investigation", List.of());
                });

        List<Document> first = strategy.callSearchRelatedContextBase(pastRecordEvent("event-margin-1"), 3, 0.7d);
        firstRun.set(false);
        List<Document> second = strategy.callSearchRelatedContextBase(pastRecordEvent("event-margin-2"), 3, 0.7d);

        assertThat(first).extracting(Document::getId).containsExactly("doc-1", "doc-2", "doc-3");
        assertThat(second).extracting(Document::getId).containsExactly("doc-1", "doc-2", "doc-3");
        ArgumentCaptor<SearchRequest> searchRequestCaptor = ArgumentCaptor.forClass(SearchRequest.class);
        verify(unifiedVectorService, Mockito.atLeastOnce()).searchSimilar(searchRequestCaptor.capture());
        assertThat(searchRequestCaptor.getAllValues()).extracting(SearchRequest::getTopK).contains(6).doesNotContain(3);
    }

    @Test
    @DisplayName("searchRelatedContextBase keeps one copy of a record that more than one search found, whatever its document ID")
    void searchRelatedContextBase_keepsOneCopyOfARecordFoundByMoreThanOneSearch() {
        AtomicInteger copies = new AtomicInteger();
        when(unifiedVectorService.searchSimilar(any(SearchRequest.class)))
                .thenAnswer(invocation -> List.of(Document.builder()
                        .id("copy-" + copies.incrementAndGet())
                        .text("User exported project GB-500")
                        .metadata(Map.of("userId", "persona_fin_lead", "documentType", "behavior",
                                "eventId", "event-shared", "timestamp", "2026-09-24T09:00"))
                        .score(0.80)
                        .build()));
        when(baselineLearningService.describeBaselineMaturity(any(), any(), any()))
                .thenReturn(new BaselineLearningService.BaselineMaturitySnapshot(
                        true, true, true, true, true, List.of("ACCESS_HOURS")));
        when(promptContextAuthorizationService.authorize(
                any(SecurityEvent.class),
                any(),
                ArgumentMatchers.<List<Document>>any()))
                .thenAnswer(invocation -> {
                    List<Document> documents = invocation.getArgument(2);
                    return new AuthorizedPromptContext(documents, documents.size(), documents.size(), 0,
                            "security_investigation", List.of());
                });

        List<Document> result = strategy.callSearchRelatedContextBase(pastRecordEvent("event-copies"), 3, 0.7d);

        assertThat(copies.get()).isGreaterThan(1);
        assertThat(result).hasSize(1);
        assertThat(result.get(0).getMetadata()).containsEntry("eventId", "event-shared");
    }

    /**
     * A search after one that timed out on the same event (Layer2 after Layer1) writes what it found and
     * keeps the earlier timeout as a fact of its own. The past record lookup writes the event's state.
     */
    @Test
    @DisplayName("A search after a timed out search writes what it found and keeps the timeout apart")
    void aSearchAfterATimedOutSearchWritesWhatItFoundAndKeepsTheTimeoutApart() {
        SecurityEvent event = pastRecordEvent("event-after-timeout");
        event.getMetadata().put("ragTimedOut", true);
        event.getMetadata().put("ragRetrievalState", "TIMEOUT");
        event.getMetadata().put("ragAbsenceReason", "TIMEOUT");
        event.getMetadata().put("relatedDocumentCount", 0);
        chooses(event, MeasuredVariant.RECORD_EXACT);
        when(unifiedVectorService.pastRecordQuery()).thenReturn(pastRecordsReading(() -> List.of(pastRecord("found-1"))));
        authorizeEveryRecord();

        List<Document> result = strategy.callSearchRelatedContextBase(event, 3, 0.7d);

        assertThat(result).hasSize(1);
        assertThat(event.getMetadata())
                .containsEntry("ragRetrievalState", "AVAILABLE")
                .containsEntry("ragTimedOut", false)
                .containsEntry("relatedDocumentCount", 1)
                .containsEntry("ragCandidateDocumentCount", 1)
                .containsEntry("ragEarlierRetrievalState", "TIMEOUT")
                .doesNotContainKey("ragAbsenceReason");
    }

    /** A search whose own wait ran out while it ran does not write its late records over the timeout. */
    @Test
    @DisplayName("A search that timed out while running does not write its late records")
    void aSearchThatTimedOutWhileRunningDoesNotWriteItsLateRecords() {
        SecurityEvent event = pastRecordEvent("event-late");
        event.getMetadata().put("ragTimedOut", false);
        event.getMetadata().put("ragRetrievalState", "NOT_REQUESTED");
        chooses(event, MeasuredVariant.RECORD_EXACT);
        when(unifiedVectorService.pastRecordQuery()).thenReturn(pastRecordsReading(() -> {
            // The waiting layer gives up while the search still runs on the event it writes.
            event.getMetadata().put("ragTimedOut", true);
            event.getMetadata().put("ragRetrievalState", "TIMEOUT");
            return List.of(pastRecord("late-1"));
        }));
        authorizeEveryRecord();

        strategy.callSearchRelatedContextBase(event, 3, 0.7d);

        assertThat(event.getMetadata())
                .containsEntry("ragRetrievalState", "TIMEOUT")
                .containsEntry("ragTimedOut", true)
                .doesNotContainKey("ragEarlierRetrievalState");
    }

    /** A search that a newer one on the same event overtook does not write over what the newer found. */
    @Test
    @DisplayName("A search that a newer one overtook does not write over it")
    void aSearchThatANewerOneOvertookDoesNotWriteOverIt() {
        SecurityEvent event = pastRecordEvent("event-overtaken");
        AtomicBoolean newerStarted = new AtomicBoolean();
        AtomicBoolean newerRunning = new AtomicBoolean();
        chooses(event, MeasuredVariant.RECORD_EXACT);
        when(unifiedVectorService.pastRecordQuery()).thenReturn(pastRecordsReading(
                () -> newerRunning.get() ? List.of() : List.of(pastRecord("older-1"))));
        // The newer search starts where the older one's records are authorized, before the older one writes.
        when(promptContextAuthorizationService.authorize(
                any(SecurityEvent.class),
                any(),
                ArgumentMatchers.<List<Document>>any()))
                .thenAnswer(invocation -> {
                    if (newerStarted.compareAndSet(false, true)) {
                        newerRunning.set(true);
                        strategy.callSearchRelatedContextBase(event, 3, 0.7d);
                        newerRunning.set(false);
                    }
                    List<Document> documents = invocation.getArgument(2);
                    return new AuthorizedPromptContext(documents, documents.size(), documents.size(), 0,
                            "security_investigation", List.of());
                });

        List<Document> older = strategy.callSearchRelatedContextBase(event, 3, 0.7d);

        assertThat(older).isNotEmpty();
        assertThat(event.getMetadata())
                .containsEntry("ragRetrievalState", "ZERO_RESULTS")
                .containsEntry("relatedDocumentCount", 0);
    }

    /** The exact lookup of a store with one past record group on the request's target, reading the records given. */
    private static PastRecordQuery pastRecordsReading(Supplier<List<Document>> records) {
        return new PastRecordQuery() {
            @Override
            public boolean available() {
                return true;
            }

            @Override
            public List<PastRecordGroup> groups(PastRecordScope scope) {
                return List.of(new PastRecordGroup("/api/documents/{documentId}", "/api/documents/resource-001", "GET",
                        1, LocalDateTime.of(2026, 9, 24, 9, 0)));
            }

            @Override
            public List<Document> records(PastRecordScope scope, List<String> firstPaths, int limit) {
                return records.get();
            }
        };
    }

    private static Document pastRecord(String eventId) {
        return Document.builder()
                .id(eventId)
                .text("User exported project GB-500")
                .metadata(Map.of("userId", "persona_fin_lead", "documentType", "behavior",
                        "eventId", eventId, "timestamp", "2026-09-24T09:00"))
                .score(0.80)
                .build();
    }

    private void authorizeEveryRecord() {
        when(promptContextAuthorizationService.authorize(
                any(SecurityEvent.class),
                any(),
                ArgumentMatchers.<List<Document>>any()))
                .thenAnswer(invocation -> {
                    List<Document> documents = invocation.getArgument(2);
                    return new AuthorizedPromptContext(documents, documents.size(), documents.size(), 0,
                            "security_investigation", List.of());
                });
    }

    private SecurityEvent pastRecordEvent(String eventId) {
        SecurityEvent event = SecurityEvent.builder()
                .eventId(eventId)
                .userId("persona_fin_lead")
                .sourceIp("10.10.0.20")
                .metadata(new LinkedHashMap<>(Map.of(
                        "organizationId", "demo-org",
                        "resourceId", "resource-001",
                        "httpMethod", "GET")))
                .build();
        when(eventEnricher.getTargetResource(any(SecurityEvent.class))).thenReturn(Optional.of("/api/documents/resource-001"));
        return event;
    }

    /** The metadata of an attempt is a guarded map; a step that makes it writable keeps it, with its lock. */
    @Test
    @DisplayName("A guarded metadata is kept and not replaced by a map without a lock")
    void aGuardedMetadataIsKeptAndNotReplacedByAMapWithoutALock() {
        Map<String, Object> guarded = Collections.synchronizedMap(new LinkedHashMap<>());
        guarded.put("kept", "yes");
        SecurityEvent event = SecurityEvent.builder().metadata(guarded).build();

        Map<String, Object> writable = AbstractTieredStrategy.ensureMutableEventMetadata(event);

        assertThat(writable).isSameAs(guarded);
        assertThat(event.getMetadata()).isSameAs(guarded);
        assertThat(SecurityEvent.isGuardedMetadata(event.getMetadata())).isTrue();
    }

    /** The rule stays as it was for a map that is not writable: a writable copy is set on the event. */
    @Test
    @DisplayName("A map that cannot be written to is still replaced by a writable copy")
    void aMapThatCannotBeWrittenToIsStillReplacedByAWritableCopy() {
        SecurityEvent event = SecurityEvent.builder().metadata(Map.of("kept", "yes")).build();

        Map<String, Object> writable = AbstractTieredStrategy.ensureMutableEventMetadata(event);
        writable.put("added", "too");

        assertThat(event.getMetadata()).isSameAs(writable).containsEntry("kept", "yes").containsEntry("added", "too");
    }
}
