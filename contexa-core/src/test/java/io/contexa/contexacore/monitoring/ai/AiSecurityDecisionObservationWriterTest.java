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
package io.contexa.contexacore.monitoring.ai;

import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.processor.ProcessingResult;
import io.contexa.contexacore.monitoring.ai.AiSecurityDecisionObservationWriter.AnalysisFailure;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.core.JdbcOperations;

import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionOutputContract;
import io.contexa.contexacore.std.components.prompt.PromptRuntimeTelemetrySupport;
import java.sql.Date;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AiSecurityDecisionObservationWriterTest {

    /** The observation keeps the reason codes next to the final reasoning. */
    @Test
    @DisplayName("Record decision keeps the reason codes")
    void recordDecision_keepsTheReasonCodes() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer = new AiSecurityDecisionObservationWriter(
                () -> jdbcOperations, ContexaJsonMappers.mapper(), "openai", "gpt-6-luna");
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-w43")
                .userId("user-1")
                .sessionId("session-1")
                .metadata(Map.of("protectableDeclared", true, "requestId", "request-w43"))
                .build();
        ProcessingResult result = ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.CHALLENGE.name())
                .reasoning("The export time differs from usual.")
                .reasonCodes(List.of(new SecurityDecisionOutputContract.Citation("DEVIATION_TIME", "F1")))
                .llmDecisionPresent(true)
                .build();

        writer.recordDecision(event, result, ZeroTrustAction.CHALLENGE);

        assertThat(firstInsertArgs(jdbcOperations).get("metadata_json")).asString()
                .contains("\"finalDecisionReasonCodes\":[{\"code\":\"DEVIATION_TIME\",\"fact\":\"F1\"}]");
    }

    /**
     * A decision whose row is not stored is not enforced. The caller chooses its path, and may send a header of any length:
     * each is cut to its column. The user and the tenant are kept whole, as the cut name may be another's.
     */
    @Test
    @DisplayName("Record decision cuts what the caller chose to its column, and never the user")
    void recordDecision_cutsWhatTheCallerChose() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer = new AiSecurityDecisionObservationWriter(
                () -> jdbcOperations, ContexaJsonMappers.mapper(), "p".repeat(200), "m".repeat(200));
        String user = "k".repeat(255);
        String tenant = "t".repeat(255);
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-long")
                .userId(user)
                .metadata(Map.of("protectableDeclared", true, "requestId", "r".repeat(300), "tenantId", tenant,
                        "correlationId", "c".repeat(300), "testRunId", "x".repeat(4000), "httpMethod", "M".repeat(40),
                        "requestPath", "/" + "a".repeat(3000), "resourceId", "s".repeat(900),
                        "templateKey", "k".repeat(300)))
                .build();
        ProcessingResult result = ProcessingResult.builder().success(true).action(ZeroTrustAction.BLOCK.name())
                .llmDecisionPresent(true).build();

        writer.recordDecision(event, result, ZeroTrustAction.BLOCK);

        Map<String, Object> args = firstInsertArgs(jdbcOperations);
        assertThat(args.get("user_id")).isEqualTo(user);
        assertThat(args.get("tenant_id")).isEqualTo(tenant);
        Map.of("request_id", 160, "correlation_id", 160, "test_run_id", 160, "http_method", 16, "request_path", 2048,
                "resource_id", 512, "model_provider", 128, "model_id", 160, "prompt_template_key", 160)
                .forEach((column, length) -> assertThat(args.get(column)).as(column).asString().hasSize(length));
    }

    /** An observation names the session by its reference, in its column and in its metadata. */
    @Test
    @DisplayName("Record decision keeps no live session ID")
    void recordDecision_keepsNoLiveSessionId() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer = new AiSecurityDecisionObservationWriter(
                () -> jdbcOperations, ContexaJsonMappers.mapper(), "openai", "gpt-6-luna");
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-session")
                .userId("user-1")
                .sessionId("LIVE-SESSION-1")
                .metadata(Map.of("protectableDeclared", true, "requestId", "request-session",
                        "sessionId", "LIVE-SESSION-1"))
                .build();

        writer.recordDecision(event, null, ZeroTrustAction.PENDING_ANALYSIS);

        Map<String, Object> args = firstInsertArgs(jdbcOperations);
        assertThat(args.get("session_id")).isEqualTo(RequestFactRedaction.sessionReference("LIVE-SESSION-1"));
        assertThat(String.valueOf(args)).doesNotContain("LIVE-SESSION-1");
    }

    /**
     * A decision that never reached a model (it timed out in the queue) names no model. It named the
     * configured one, as if that model had been asked.
     */
    @Test
    @DisplayName("Record decision no model called names no model")
    void recordDecision_noModelCalled_namesNoModel() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer = new AiSecurityDecisionObservationWriter(
                () -> jdbcOperations, ContexaJsonMappers.mapper(), "anthropic", "claude-haiku-5-5");
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-queue")
                .userId("user-1")
                .metadata(Map.of("protectableDeclared", true, "requestId", "request-queue",
                        "decisionFailureCategory", "QUEUE_TIMEOUT"))
                .build();

        writer.recordDecision(event, null, ZeroTrustAction.PENDING_ANALYSIS);

        Map<String, Object> args = firstInsertArgs(jdbcOperations);
        assertThat(args.get("failure_type")).isEqualTo("QUEUE_TIMEOUT");
        assertThat(args.get("model_id")).isNull();
        assertThat(args.get("model_provider")).isNull();
    }

    /** A model that was asked and did not answer stays named: the selection says which one it was. */
    @Test
    @DisplayName("Record decision model asked without an answer names the selected model")
    void recordDecision_modelAskedWithoutAnAnswer_namesTheSelectedModel() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer = new AiSecurityDecisionObservationWriter(
                () -> jdbcOperations, ContexaJsonMappers.mapper(), "anthropic", "claude-haiku-5-5");
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-asked")
                .userId("user-1")
                .metadata(Map.of("protectableDeclared", true, "requestId", "request-asked",
                        "selectedModelId", "claude-sonnet-5-5", "selectedModelProvider", "anthropic",
                        "rawExecutionSucceeded", false))
                .build();

        writer.recordDecision(event, null, ZeroTrustAction.PENDING_ANALYSIS);

        assertThat(firstInsertArgs(jdbcOperations).get("model_id")).isEqualTo("claude-sonnet-5-5");
    }

    /** The record names the model that answered, which is the model the provider says it ran. */
    @Test
    @DisplayName("Record decision model answered names the model that answered")
    void recordDecision_modelAnswered_namesTheModelThatAnswered() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer = new AiSecurityDecisionObservationWriter(
                () -> jdbcOperations, ContexaJsonMappers.mapper(), "anthropic", "claude-haiku-5-5");
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-answered")
                .userId("user-1")
                .metadata(Map.of("protectableDeclared", true, "requestId", "request-answered",
                        "selectedModelId", "claude-sonnet-5-5", "providerResponseModel", "claude-sonnet-5-5-20261014"))
                .build();
        ProcessingResult result = ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.ALLOW.name())
                .llmDecisionPresent(true)
                .build();

        writer.recordDecision(event, result, ZeroTrustAction.ALLOW);

        assertThat(firstInsertArgs(jdbcOperations).get("model_id")).isEqualTo("claude-sonnet-5-5-20261014");
    }

    @Test
    @DisplayName("Protectable LLM decision should store one neutral observation with audit fields")
    void recordDecision_protectableDecision_shouldStoreNeutralObservation() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer = new AiSecurityDecisionObservationWriter(
                () -> jdbcOperations,
                ContexaJsonMappers.mapper(),
                "openai",
                "gpt-5-nano");
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-protectable")
                .userId("user-1")
                .sessionId("session-1")
                .sourceIp("192.0.2.10")
                .userAgent("Contexa-Test-Agent")
                .metadata(Map.of(
                        "protectableDeclared", true,
                        "requestId", "request-1",
                        "httpMethod", "GET",
                        "requestPath", "/protected/resource",
                        "resourceId", "resource-1"))
                .build();
        ProcessingResult result = ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.CHALLENGE.name())
                .proposedAction(ZeroTrustAction.CHALLENGE.name())
                .llmAuditRiskScore(0.32d)
                .llmAuditConfidence(0.82d)
                .processingTimeMs(123L)
                .llmDecisionPresent(true)
                .build();

        String observationId = writer.recordDecision(event, result, ZeroTrustAction.CHALLENGE);

        assertThat(observationId).isNotBlank();
        Map<String, Object> args = firstInsertArgs(jdbcOperations);
        assertThat(args.get("trigger_source")).isEqualTo("PROTECTABLE");
        assertThat(args.get("context_binding_hash")).asString().isNotBlank();
        assertThat(args.get("trigger_relation")).isEqualTo("NOT_APPLICABLE");
        assertThat(args.get("decision_boundary_mode")).isNull();
        assertThat(args.get("model_provider")).isEqualTo("openai");
        assertThat(args.get("model_id")).isEqualTo("gpt-5-nano");
        assertThat(args.get("final_action")).isEqualTo("CHALLENGE");
        assertThat(args.get("llm_risk_score")).isEqualTo(0.32d);
        assertThat(args.get("llm_confidence")).isEqualTo(0.82d);
        assertThat(args.get("llm_latency_ms")).as("the time to handle the request is not the model's").isNull();
        assertThat(args.get("metadata_json")).asString().contains("\"contextBindingHash\"");
        assertThat(args.get("outcome_class")).isEqualTo("NOT_APPLICABLE");
        assertThat(args.get("success")).isEqualTo(true);
        // one observation insert, then the update of the time it took to store
        verify(jdbcOperations, times(2)).update(anyString(), any(Object[].class));
    }

    /** The time the row took to store reaches its row once the row is stored. */
    @Test
    @DisplayName("The time the row took to store reaches its row")
    void theTimeTheRowTookToStoreReachesItsRow() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer =
                new AiSecurityDecisionObservationWriter(() -> jdbcOperations, ContexaJsonMappers.mapper());
        SecurityEvent event = SecurityEvent.builder().eventId("event-persist").userId("user-1")
                .metadata(Map.of("requestId", "request-persist")).build();
        ProcessingResult result = ProcessingResult.builder().success(true).action(ZeroTrustAction.ALLOW.name())
                .llmDecisionPresent(true).build();

        String observationId = writer.recordDecision(event, result, ZeroTrustAction.ALLOW);

        ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
        verify(jdbcOperations, times(2)).update(sql.capture(), args.capture());
        assertThat(sql.getAllValues().get(1)).contains("SET persist_ms = ?");
        assertThat(args.getAllValues().get(1)[0]).isInstanceOf(Long.class);
        assertThat((Long) args.getAllValues().get(1)[0]).isNotNegative();
        assertThat(args.getAllValues().get(1)[1]).isEqualTo(observationId);
    }

    /**
     * A decision whose model answer still broke a decision rule is inserted with its review queue entry in
     * one statement; a test run's is not queued.
     */
    @Test
    @DisplayName("A decision whose answer broke a rule joins the review queue with its row")
    void aDecisionWhoseAnswerBrokeARuleJoinsTheReviewQueueWithItsRow() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer =
                new AiSecurityDecisionObservationWriter(() -> jdbcOperations, ContexaJsonMappers.mapper());
        List<Map<String, Object>> breaches = List.of(Map.of("layer", "Layer1", "rule",
                "REQUIRED_BLOCK_BOUNDARY_ACTION_MISMATCH"));
        ProcessingResult result = ProcessingResult.builder().success(true).action(ZeroTrustAction.ALLOW.name())
                .llmDecisionPresent(true).build();

        writer.recordDecision(SecurityEvent.builder().eventId("event-broken").userId("user-1")
                .metadata(Map.of("requestId", "request-broken", PromptRuntimeTelemetrySupport.RULE_BREACHES, breaches))
                .build(), result, ZeroTrustAction.ALLOW);
        writer.recordDecision(SecurityEvent.builder().eventId("event-tested").userId("user-1")
                .metadata(Map.of("requestId", "request-tested", "testRunId", "run-1",
                        PromptRuntimeTelemetrySupport.RULE_BREACHES, breaches)).build(), result, ZeroTrustAction.ALLOW);

        ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
        verify(jdbcOperations, times(4)).update(sql.capture(), args.capture());
        assertThat(sql.getAllValues().get(0)).startsWith("WITH decided AS (INSERT INTO ctxa_ai_security_decision_observation")
                .contains("INSERT INTO ctxa_zt_review_queue");
        assertThat(args.getAllValues().get(0)).hasSize(81);
        assertThat(args.getAllValues().get(0)[78]).as("the day of the queue").isInstanceOf(Date.class);
        assertThat(args.getAllValues().get(0)[80]).isEqualTo(AiSecurityDecisionObservationWriter.REVIEW_RULE_BREACH);
        assertThat(sql.getAllValues().get(2)).as("a test run is no decision to review")
                .doesNotContain("ctxa_zt_review_queue");
        assertThat(AiSecurityDecisionObservationWriter.observationInsert(2, true))
                .contains("queued AS (INSERT INTO ctxa_zt_review_queue").contains("INSERT INTO ctxa_zt_decision_reason");
    }

    /** A first block SHADOW would have made waits for review; an ALLOW does not. */
    @Test
    @DisplayName("A block shadow would have made joins the review queue")
    void aBlockShadowWouldHaveMadeJoinsTheReviewQueue() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer =
                new AiSecurityDecisionObservationWriter(() -> jdbcOperations, ContexaJsonMappers.mapper());
        ProcessingResult block = ProcessingResult.builder().success(true).action(ZeroTrustAction.BLOCK.name())
                .llmDecisionPresent(true).build();

        writer.recordDecision(SecurityEvent.builder().eventId("event-shadow-block").userId("user-1")
                .metadata(Map.of("requestId", "request-shadow-block", "runtimeEnforcementMode", "SHADOW")).build(),
                block, ZeroTrustAction.BLOCK);
        writer.recordDecision(SecurityEvent.builder().eventId("event-enforced-block").userId("user-1")
                .metadata(Map.of("requestId", "request-enforced-block", "runtimeEnforcementMode", "ENFORCE")).build(),
                block, ZeroTrustAction.BLOCK);

        ArgumentCaptor<String> sql = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Object[]> args = ArgumentCaptor.forClass(Object[].class);
        verify(jdbcOperations, times(4)).update(sql.capture(), args.capture());
        assertThat(sql.getAllValues().get(0)).contains("INSERT INTO ctxa_zt_review_queue");
        assertThat(args.getAllValues().get(0)[80]).isEqualTo(AiSecurityDecisionObservationWriter.REVIEW_SHADOW_BLOCK);
        assertThat(sql.getAllValues().get(2)).as("an enforced block blocks the account; its review is the block list's")
                .doesNotContain("ctxa_zt_review_queue");
    }

    @Test
    @DisplayName("Technical fallback should retain failure classification and audit data")
    void recordDecision_technicalFallback_shouldRetainFailureAudit() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer =
                new AiSecurityDecisionObservationWriter(() -> jdbcOperations, ContexaJsonMappers.mapper());
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-fallback")
                .userId("user-fallback")
                .metadata(Map.of("requestId", "request-fallback"))
                .build();
        ProcessingResult result = ProcessingResult.builder()
                .success(false)
                .action(ZeroTrustAction.BLOCK.name())
                .llmDecisionPresent(false)
                .technicalFallbackApplied(true)
                .technicalFallbackCategory("JSON_PARSE_ERROR")
                .technicalFallbackReason("structured response parse failed")
                .processingTimeMs(17L)
                .build();

        writer.recordDecision(event, result, ZeroTrustAction.PENDING_ANALYSIS);

        Map<String, Object> args = firstInsertArgs(jdbcOperations);
        assertThat(args.get("final_action")).isEqualTo("PENDING_ANALYSIS");
        assertThat(args.get("llm_latency_ms")).as("no call of the model was reported").isNull();
        assertThat(args.get("failure_type")).isEqualTo("PARSER_FAILURE");
        assertThat(args.get("fallback_category")).isEqualTo("JSON_PARSE_ERROR");
        assertThat(args.get("outcome_class")).isEqualTo("NOT_APPLICABLE");
        assertThat(args.get("success")).isEqualTo(false);
    }

    @Test
    @DisplayName("Why the provider gave no decision is kept as the failure type")
    void recordDecision_providerAnswerFailure_shouldKeepItsCategory() {
        for (String category : new String[]{"OUTPUT_TRUNCATED", "PROVIDER_REFUSAL", "PROVIDER_OVERLOADED",
                "PROVIDER_RATE_LIMITED", "PROVIDER_REQUEST_REJECTED"}) {
            JdbcOperations jdbcOperations = jdbcOperations();
            AiSecurityDecisionObservationWriter writer =
                    new AiSecurityDecisionObservationWriter(() -> jdbcOperations, ContexaJsonMappers.mapper());
            SecurityEvent event = SecurityEvent.builder()
                    .eventId("event-" + category)
                    .userId("user-provider")
                    .metadata(Map.of("requestId", "request-" + category,
                            "securityDecisionParseFailureCategory", category,
                            "securityDecisionFallbackReason", "LLM_EXECUTION_FAILED"))
                    .build();
            ProcessingResult result = ProcessingResult.builder()
                    .success(false)
                    .action(ZeroTrustAction.CHALLENGE.name())
                    .llmDecisionPresent(false)
                    .technicalFallbackApplied(true)
                    .technicalFallbackCategory(category)
                    .technicalFallbackReason("LLM_EXECUTION_FAILED")
                    .processingTimeMs(11L)
                    .build();

            writer.recordDecision(event, result, ZeroTrustAction.CHALLENGE);

            assertThat(firstInsertArgs(jdbcOperations).get("failure_type")).as(category).isEqualTo(category);
        }
    }

    @Test
    @DisplayName("Response-action fallback should be recorded as parser failure, not technical fallback")
    void recordDecision_responseActionFallback_shouldClassifyParserFailure() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer =
                new AiSecurityDecisionObservationWriter(() -> jdbcOperations, ContexaJsonMappers.mapper());
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-response-fallback")
                .userId("user-response-fallback")
                .metadata(Map.of("requestId", "request-response-fallback"))
                .build();
        ProcessingResult result = ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.CHALLENGE.name())
                .proposedAction(ZeroTrustAction.CHALLENGE.name())
                .llmDecisionPresent(false)
                .technicalFallbackApplied(false)
                .responseActionFallbackApplied(true)
                .responseActionFallbackCategory("ACTION_FORMAT_INVALID")
                .responseActionFallbackReason("Security decision response action was repaired")
                .responseActionFallbackAction(ZeroTrustAction.CHALLENGE.name())
                .processingTimeMs(19L)
                .build();

        writer.recordDecision(event, result, ZeroTrustAction.CHALLENGE);

        Map<String, Object> args = firstInsertArgs(jdbcOperations);
        assertThat(args.get("llm_decision_present")).isEqualTo(false);
        assertThat(args.get("parser_failure")).isEqualTo(true);
        assertThat(args.get("technical_fallback")).isEqualTo(false);
        assertThat(args.get("failure_type")).isEqualTo("PARSER_FAILURE");
        assertThat(args.get("fallback_category")).isEqualTo("ACTION_FORMAT_INVALID");
        assertThat(args.get("fallback_reason")).asString().contains("response action was repaired");
        assertThat(args.get("success")).isEqualTo(false);
    }
    /**
     * When the model's answer never came (an outage, a contract violation left after the retry) and the
     * parser filled the action, the observation is a technical fallback, not a parser failure.
     */
    @Test
    @DisplayName("An answer that never came is a technical fallback not a parser failure")
    void anAnswerThatNeverCameIsATechnicalFallbackNotAParserFailure() {
        for (String category : List.of("MODEL_UNAVAILABLE", "VALIDATION_FAILED")) {
            JdbcOperations jdbcOperations = jdbcOperations();
            AiSecurityDecisionObservationWriter writer =
                    new AiSecurityDecisionObservationWriter(() -> jdbcOperations, ContexaJsonMappers.mapper());
            SecurityEvent event = SecurityEvent.builder()
                    .eventId("event-no-answer-" + category)
                    .userId("user-no-answer")
                    .metadata(Map.of("requestId", "request-no-answer-" + category,
                            "rawExecutionSucceeded", false,
                            "securityDecisionParsingFallbackApplied", true,
                            "structuredOutputFailureCategory", category))
                    .build();
            ProcessingResult result = ProcessingResult.builder()
                    .success(true)
                    .action(ZeroTrustAction.CHALLENGE.name())
                    .llmDecisionPresent(false)
                    .technicalFallbackApplied(true)
                    .technicalFallbackCategory(category)
                    .processingTimeMs(21L)
                    .build();

            writer.recordDecision(event, result, ZeroTrustAction.CHALLENGE);

            Map<String, Object> args = firstInsertArgs(jdbcOperations);
            assertThat(args.get("technical_fallback")).as(category).isEqualTo(true);
            assertThat(args.get("parser_failure")).as(category).isEqualTo(false);
            assertThat(args.get("fallback_category")).as(category).isEqualTo(category);
            assertThat(args.get("failure_type")).as(category).isNotEqualTo("PARSER_FAILURE");
        }
    }

    /**
     * The call time column reads providerCallMs, and the time is not copied again as a
     * latency key into the stored metadata.
     */
    @Test
    @DisplayName("The call time column reads the provider call time and is not copied again")
    void theCallTimeColumnReadsTheProviderCallTimeAndIsNotCopiedAgain() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer =
                new AiSecurityDecisionObservationWriter(() -> jdbcOperations, ContexaJsonMappers.mapper());
        SecurityEvent event = SecurityEvent.builder()
                .eventId("event-provider-call")
                .userId("user-provider-call")
                .metadata(Map.of("requestId", "request-provider-call", "providerCallMs", 321L))
                .build();
        ProcessingResult result = ProcessingResult.builder()
                .success(true)
                .action(ZeroTrustAction.ALLOW.name())
                .llmDecisionPresent(true)
                .processingTimeMs(400L)
                .build();

        writer.recordDecision(event, result, ZeroTrustAction.ALLOW);

        Map<String, Object> args = firstInsertArgs(jdbcOperations);
        assertThat(args.get("openai_call_ms")).isEqualTo(321L);
        assertThat(args.get("llm_latency_ms")).isEqualTo(321L);
        assertThat(String.valueOf(args.get("metadata_json")))
                .doesNotContain("latencyOpenAiCallMs")
                .doesNotContain("latencyProviderCallMs");
    }

    /** Two calls of a decision: the model took both, while the single field holds the last one. */
    @Test
    @DisplayName("The model time of a decision is that of all its calls")
    void theModelTimeOfADecisionIsThatOfAllItsCalls() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer =
                new AiSecurityDecisionObservationWriter(() -> jdbcOperations, ContexaJsonMappers.mapper());
        Map<String, Object> metadata = new LinkedHashMap<>(Map.of("requestId", "request-two-calls",
                "providerCallMs", 1_682L));
        PromptRuntimeTelemetrySupport.appendModelCalls(metadata, "Layer1", PromptRuntimeTelemetrySupport.withModelCall(
                PromptRuntimeTelemetrySupport.withModelCall(null, 2_678L, 0L, 30_000L, 5_580, null, 89, false),
                1_682L, 0L, 30_000L, 5_622, null, 91, false));
        SecurityEvent event = SecurityEvent.builder().eventId("event-two-calls").userId("user-two-calls")
                .metadata(metadata).build();

        writer.recordDecision(event, modelDecision(ZeroTrustAction.ALLOW), ZeroTrustAction.ALLOW);

        Map<String, Object> args = firstInsertArgs(jdbcOperations);
        assertThat(args.get("openai_call_ms")).isEqualTo(4_360L);
        assertThat(args.get("llm_latency_ms")).isEqualTo(4_360L);
        assertThat(args.get("prompt_tokens")).isEqualTo(11_202L);
        assertThat(args.get("output_tokens")).isEqualTo(180L);
        assertThat(args.get("model_call_count")).isEqualTo(2);
    }

    /**
     * The counts of this node, as the console counts decisions: a decision by its action and mode, a decision the
     * engine set without the model also as a failure, and an analysis that ended without a decision only as one.
     */
    @Test
    @DisplayName("The writer counts the decisions it stored and the analyses without one")
    void theWriterCountsTheDecisionsItStoredAndTheAnalysesWithoutOne() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer =
                new AiSecurityDecisionObservationWriter(() -> jdbcOperations, ContexaJsonMappers.mapper());

        writer.recordDecision(counted("allowed", "ENFORCE", Map.of()), modelDecision(ZeroTrustAction.ALLOW),
                ZeroTrustAction.ALLOW);
        writer.recordDecision(counted("blocked", "ENFORCE", Map.of()), modelDecision(ZeroTrustAction.BLOCK),
                ZeroTrustAction.BLOCK);
        writer.recordDecision(counted("not-enforced", "SHADOW", Map.of()), modelDecision(ZeroTrustAction.BLOCK),
                ZeroTrustAction.BLOCK);
        writer.recordDecision(counted("no-model", "ENFORCE", Map.of()), ProcessingResult.builder().success(true)
                .technicalFallbackApplied(true).technicalFallbackCategory("MODEL_TIMEOUT").build(),
                ZeroTrustAction.CHALLENGE);
        writer.recordDecision(counted("timed-out", "ENFORCE", Map.of("decisionFailureCategory", "EVENT_TIMEOUT")), null,
                ZeroTrustAction.PENDING_ANALYSIS);
        writer.recordDecision(counted("refused", "ENFORCE", Map.of("decisionFailureCategory",
                "REJECTED_BACKPRESSURE")), null, ZeroTrustAction.PENDING_ANALYSIS);

        assertThat(writer.decisions("ENFORCE", ZeroTrustAction.ALLOW)).isEqualTo(1);
        assertThat(writer.decisions("ENFORCE", ZeroTrustAction.BLOCK)).isEqualTo(1);
        assertThat(writer.decisions("SHADOW", ZeroTrustAction.BLOCK)).isEqualTo(1);
        assertThat(writer.decisions("ENFORCE", ZeroTrustAction.CHALLENGE)).isEqualTo(1);
        assertThat(writer.decisions("ENFORCE", ZeroTrustAction.ESCALATE)).isZero();
        assertThat(writer.failures(AnalysisFailure.MODEL_LESS)).isEqualTo(1);
        assertThat(writer.failures(AnalysisFailure.TIMEOUT)).isEqualTo(1);
        assertThat(writer.failures(AnalysisFailure.REJECTED)).isEqualTo(1);
        assertThat(writer.failures(AnalysisFailure.NOT_STORED)).isZero();
    }

    @Test
    @DisplayName("A decision that could not be stored counts as such and as no decision")
    void aDecisionThatCouldNotBeStoredCountsAsSuch() {
        JdbcOperations jdbcOperations = mock(JdbcOperations.class);
        when(jdbcOperations.update(anyString(), any(Object[].class)))
                .thenThrow(new DataAccessResourceFailureException("database down"));
        AiSecurityDecisionObservationWriter writer =
                new AiSecurityDecisionObservationWriter(() -> jdbcOperations, ContexaJsonMappers.mapper());

        writer.recordDecision(counted("lost", "ENFORCE", Map.of()), modelDecision(ZeroTrustAction.BLOCK),
                ZeroTrustAction.BLOCK);

        assertThat(writer.failures(AnalysisFailure.NOT_STORED)).isEqualTo(1);
        assertThat(writer.decisions("ENFORCE", ZeroTrustAction.BLOCK)).isZero();
    }

    private static ProcessingResult modelDecision(ZeroTrustAction action) {
        return ProcessingResult.builder().success(true).action(action.name()).llmDecisionPresent(true).build();
    }

    private static SecurityEvent counted(String id, String mode, Map<String, Object> more) {
        Map<String, Object> metadata = new LinkedHashMap<>(Map.of("requestId", "request-" + id,
                "decisionBoundaryMode", mode));
        metadata.putAll(more);
        return SecurityEvent.builder().eventId("event-" + id).userId("user-" + id).metadata(metadata).build();
    }

    /** A row stored while the event is still analysed (a timeout) finds the prompt on the event and leaves it out. */
    @Test
    @DisplayName("A record keeps the request's description and no prompt of its analysis")
    void aRecordKeepsTheRequestsDescriptionAndNoPromptOfItsAnalysis() {
        JdbcOperations jdbcOperations = jdbcOperations();
        AiSecurityDecisionObservationWriter writer =
                new AiSecurityDecisionObservationWriter(() -> jdbcOperations, ContexaJsonMappers.mapper());
        Map<String, Object> metadata = new LinkedHashMap<>(Map.of("requestId", "request-text",
                PromptRuntimeTelemetrySupport.FIRST_PASS_USER_PROMPT, "=== USER BASELINE (learned) ===",
                PromptRuntimeTelemetrySupport.LAST_USER_PROMPT, "=== USER BASELINE (learned) === second"));
        SecurityEvent event = SecurityEvent.builder().eventId("event-text").userId("user-1")
                .description("GET /documents/{no}/file").metadata(metadata).build();

        writer.recordDecision(event, null, ZeroTrustAction.PENDING_ANALYSIS);

        String stored = String.valueOf(firstInsertArgs(jdbcOperations).get("metadata_json"));
        assertThat(stored).doesNotContain("USER BASELINE").doesNotContain("UserPrompt")
                .contains("\"eventDescription\":\"GET /documents/{no}/file\"");
        // The event keeps its prompt for the analysis that still runs.
        assertThat(event.getMetadata()).containsKey(PromptRuntimeTelemetrySupport.LAST_USER_PROMPT);
    }

    @Test
    @DisplayName("Missing JDBC should leave the application flow unchanged")
    void recordDecision_withoutJdbc_shouldReturnNull() {
        AiSecurityDecisionObservationWriter writer =
                new AiSecurityDecisionObservationWriter(() -> null, ContexaJsonMappers.mapper());
        SecurityEvent event = SecurityEvent.builder().eventId("event-no-jdbc").build();

        assertThat(writer.recordDecision(event, null, ZeroTrustAction.PENDING_ANALYSIS)).isNull();
    }

    private JdbcOperations jdbcOperations() {
        JdbcOperations jdbcOperations = mock(JdbcOperations.class);
        when(jdbcOperations.update(anyString(), any(Object[].class))).thenReturn(1);
        return jdbcOperations;
    }

    private Map<String, Object> firstInsertArgs(JdbcOperations jdbcOperations) {
        ArgumentCaptor<String> sqlCaptor = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<Object[]> argsCaptor = ArgumentCaptor.forClass(Object[].class);
        // The insert, then the update of the time it took to store
        verify(jdbcOperations, atLeastOnce()).update(sqlCaptor.capture(), argsCaptor.capture());
        List<String> sqlValues = sqlCaptor.getAllValues();
        List<Object[]> argValues = argsCaptor.getAllValues();
        for (int i = 0; i < sqlValues.size(); i++) {
            if (sqlValues.get(i).contains("INSERT INTO ctxa_ai_security_decision_observation")) {
                String sql = sqlValues.get(i);
                // The observation's columns follow its INSERT; with reason codes the statement goes on to insert
                // them, and their arguments come after the observation's (after the review queue's three).
                int insert = sql.indexOf("INSERT INTO ctxa_ai_security_decision_observation");
                int open = sql.indexOf('(', insert);
                String[] columns = sql.substring(open + 1, sql.indexOf(')', open)).split(",");
                Object[] values = argValues.get(i);
                int reviewArguments = sql.contains("INSERT INTO ctxa_zt_review_queue") ? 3 : 0;
                int reasonArguments = sql.contains("INSERT INTO ctxa_zt_decision_reason")
                        ? values.length - columns.length - reviewArguments : 0;
                assertThat(values).hasSize(columns.length + reviewArguments + reasonArguments);
                assertThat(reasonArguments % 6).as("six arguments per reason code").isZero();
                Map<String, Object> row = new LinkedHashMap<>();
                for (int column = 0; column < columns.length; column++) {
                    row.put(columns[column].trim(), values[column]);
                }
                return row;
            }
        }
        throw new AssertionError("No AI security decision observation insert captured");
    }
}
