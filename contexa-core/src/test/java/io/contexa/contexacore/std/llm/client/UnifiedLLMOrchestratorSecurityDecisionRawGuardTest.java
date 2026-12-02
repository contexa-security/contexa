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
package io.contexa.contexacore.std.llm.client;

import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionResponseLite;
import io.contexa.contexacore.config.TieredLLMProperties;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.std.advisor.core.AdvisorRegistry;
import io.contexa.contexacore.std.llm.handler.StreamingHandler;
import io.contexa.contexacore.std.llm.strategy.ModelSelectionStrategy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.retry.NonTransientAiException;
import org.springframework.ai.retry.TransientAiException;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.Set;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class UnifiedLLMOrchestratorSecurityDecisionRawGuardTest {

    @Test
    @DisplayName("Execute entity should retry once when required action is missing")
    void executeEntityShouldRetryOnceWhenRequiredActionIsMissing() {
        AtomicInteger calls = new AtomicInteger();
        UnifiedLLMOrchestrator orchestrator = orchestratorReturning(calls,
                "{\"reasoning\":\"Authorization allows this medium-sensitivity request.\"}",
                "{\"action\":\"ALLOW\",\"reasoning\":\"Authorization allows this medium-sensitivity request.\"}");
        ExecutionContext context = ExecutionContext.from(new Prompt("security prompt"));
        context.setRequestId("security-raw-retry");

        SecurityDecisionResponseLite result = orchestrator
                .executeEntity(context, SecurityDecisionResponseLite.class)
                .block();

        assertThat(result).isNotNull();
        assertThat(result.getAction()).isEqualTo("ALLOW");
        assertThat(calls).hasValue(2);
        assertThat(context.getMetadata())
                .containsEntry("securityDecisionOutputRetryAttempted", true)
                .containsEntry("securityDecisionOutputRetrySucceeded", true)
                .containsEntry("securityDecisionInitialParseFailureCategory", "ACTION_MISSING")
                .containsEntry("securityDecisionInitialFallbackAction", "CHALLENGE")
                .containsEntry("securityDecisionParseFailureCategory", "NONE")
                .containsEntry("securityDecisionParsingFallbackApplied", false)
                .containsEntry("llmDecisionPresent", true);
    }

    @Test
    @DisplayName("Execute entity should use raw guarded parser for security decision lite")
    void executeEntityShouldUseRawGuardedParserForSecurityDecisionLite() {
        UnifiedLLMOrchestrator orchestrator = orchestratorReturning("""
                {
                  "action": "ALLOW",
                  "confidence": 0.9,
                  "mitre": "",
                  "reasoning": "The request has a known user and read-only scope.",
                  "riskScore":
                """);
        ExecutionContext context = ExecutionContext.from(new Prompt("security prompt"));
        context.setRequestId("security-raw-1");

        SecurityDecisionResponseLite result = orchestrator
                .executeEntity(context, SecurityDecisionResponseLite.class)
                .block();

        assertThat(result).isNotNull();
        assertThat(result.getAction()).isEqualTo("ALLOW");
        assertThat(result.getReasoning()).isEqualTo("The request has a known user and read-only scope.");
        assertThat(result.getRiskScore()).isNull();
        assertThat(context.getMetadata())
                .containsEntry("entityExecutionAttempted", false)
                .containsEntry("entityExecutionSucceeded", false)
                .containsEntry("rawExecutionAttempted", true)
                .containsEntry("rawExecutionSucceeded", true)
                .containsEntry("structuredOutputMode", "SECURITY_DECISION_RAW_GUARDED")
                .containsEntry("securityDecisionParsingMode", "RAW_GUARDED")
                .containsEntry("securityDecisionParseFailureCategory", "TRUNCATED_JSON");
    }

    @Test
    @DisplayName("Execute entity should fail closed with provider timeout category")
    void executeEntityShouldFailClosedWithProviderTimeoutCategory() {
        UnifiedLLMOrchestrator orchestrator = orchestratorFailing(new RuntimeException(new TimeoutException("provider timeout")));
        ExecutionContext context = ExecutionContext.from(new Prompt("security prompt"));
        context.setRequestId("security-raw-timeout");

        SecurityDecisionResponseLite result = orchestrator
                .executeEntity(context, SecurityDecisionResponseLite.class)
                .block();

        assertThat(result).isNotNull();
        assertThat(result.getAction()).isEqualTo("CHALLENGE");
        assertThat(context.getMetadata())
                .containsEntry("rawExecutionSucceeded", false)
                .containsEntry("securityDecisionParseFailureCategory", "PROVIDER_CALL_TIMEOUT")
                .containsEntry("securityDecisionFallbackAction", "CHALLENGE")
                .containsEntry("securityDecisionFallbackReason", "LLM_EXECUTION_FAILED");
    }
    @Test
    @DisplayName("Execute entity should fail closed when security decision raw execution fails")
    void executeEntityShouldFailClosedWhenSecurityDecisionRawExecutionFails() {
        UnifiedLLMOrchestrator orchestrator = orchestratorFailing(new IllegalStateException("connection refused"));
        ExecutionContext context = ExecutionContext.from(new Prompt("security prompt"));
        context.setRequestId("security-raw-2");

        SecurityDecisionResponseLite result = orchestrator
                .executeEntity(context, SecurityDecisionResponseLite.class)
                .block();

        assertThat(result).isNotNull();
        assertThat(result.getAction()).isEqualTo("CHALLENGE");
        assertThat(result.getReasoning()).isNull();
        assertThat(context.getMetadata())
                .containsEntry("rawExecutionSucceeded", false)
                .containsEntry("securityDecisionParseFailureCategory", "MODEL_UNAVAILABLE")
                .containsEntry("securityDecisionFallbackAction", "CHALLENGE")
                .containsEntry("securityDecisionFallbackReason", "LLM_EXECUTION_FAILED");
    }

    /**
     * Why a call gave no decision is named: the provider stopped at the output limit (the thinking used it up), refused,
     * sent an empty answer, was overloaded, limited the rate (429, after the retries) or refused the request
     * itself; only what is none of these is the model being unavailable.
     */
    @Test
    @DisplayName("Execute entity should name why the provider gave no decision")
    void executeEntityShouldNameWhyTheProviderGaveNoDecision() {
        String empty = "LLM response is null or empty - RequestId: security-raw-empty";
        assertThat(failureCategory("max_tokens", new IllegalStateException(empty))).isEqualTo("OUTPUT_TRUNCATED");
        assertThat(failureCategory("LENGTH", new IllegalStateException(empty))).isEqualTo("OUTPUT_TRUNCATED");
        assertThat(failureCategory("refusal", new IllegalStateException(empty))).isEqualTo("PROVIDER_REFUSAL");
        assertThat(failureCategory("CONTENT_FILTER", new IllegalStateException(empty))).isEqualTo("PROVIDER_REFUSAL");
        assertThat(failureCategory("end_turn", new IllegalStateException(empty))).isEqualTo("EMPTY_RESPONSE");
        assertThat(failureCategory(null, new TransientAiException("HTTP 529 - {\"type\":\"overloaded_error\"}")))
                .isEqualTo("PROVIDER_OVERLOADED");
        assertThat(failureCategory(null, new TransientAiException("HTTP 429 - {\"type\":\"rate_limit_error\"}")))
                .isEqualTo("PROVIDER_RATE_LIMITED");
        assertThat(failureCategory(null, new NonTransientAiException("HTTP 400 - invalid_request_error")))
                .isEqualTo("PROVIDER_REQUEST_REJECTED");
        assertThat(failureCategory(null, new IllegalStateException("connection refused"))).isEqualTo("MODEL_UNAVAILABLE");
    }

    /** A call the model ended at its context window is named so, not an empty answer or a cut one. */
    @Test
    @DisplayName("Execute entity should name a call ended at the context window")
    void executeEntityShouldNameACallEndedAtTheContextWindow() {
        String empty = "LLM response is null or empty - RequestId: security-raw-window";
        assertThat(failureCategory("model_context_window_exceeded", new IllegalStateException(empty)))
                .isEqualTo("MODEL_CONTEXT_WINDOW_EXCEEDED");
    }

    private String failureCategory(String finishReason, RuntimeException error) {
        UnifiedLLMOrchestrator orchestrator = new UnifiedLLMOrchestrator(noModelSelection(), noStreaming(),
                new TieredLLMProperties(), new AdvisorRegistry(), new SecurityPlaneProperties()) {
            @Override
            public Mono<String> execute(ExecutionContext context) {
                if (finishReason != null) {
                    context.addMetadata("providerFinishReason", finishReason);
                }
                return Mono.error(error);
            }
        };
        ExecutionContext context = ExecutionContext.from(new Prompt("security prompt"));
        context.setRequestId("security-raw-category");

        SecurityDecisionResponseLite result = orchestrator
                .executeEntity(context, SecurityDecisionResponseLite.class)
                .block();

        assertThat(result).isNotNull();
        assertThat(result.getAction()).isEqualTo("CHALLENGE");
        assertThat(context.getMetadata().get("structuredOutputFailureCategory"))
                .isEqualTo(context.getMetadata().get("securityDecisionParseFailureCategory"));
        return (String) context.getMetadata().get("securityDecisionParseFailureCategory");
    }

    private UnifiedLLMOrchestrator orchestratorReturning(String rawResponse) {
        return new UnifiedLLMOrchestrator(noModelSelection(), noStreaming(), new TieredLLMProperties(), new AdvisorRegistry(), new SecurityPlaneProperties()) {
            @Override
            public Mono<String> execute(ExecutionContext context) {
                return Mono.just(rawResponse);
            }
        };
    }

    private UnifiedLLMOrchestrator orchestratorReturning(AtomicInteger calls, String first, String second) {
        return new UnifiedLLMOrchestrator(noModelSelection(), noStreaming(), new TieredLLMProperties(), new AdvisorRegistry(), new SecurityPlaneProperties()) {
            @Override
            public Mono<String> execute(ExecutionContext context) {
                return Mono.just(calls.getAndIncrement() == 0 ? first : second);
            }
        };
    }

    private UnifiedLLMOrchestrator orchestratorFailing(RuntimeException error) {
        return new UnifiedLLMOrchestrator(noModelSelection(), noStreaming(), new TieredLLMProperties(), new AdvisorRegistry(), new SecurityPlaneProperties()) {
            @Override
            public Mono<String> execute(ExecutionContext context) {
                return Mono.error(error);
            }
        };
    }

    private ModelSelectionStrategy noModelSelection() {
        return new ModelSelectionStrategy() {
            @Override
            public ChatModel selectModel(ExecutionContext context) {
                return null;
            }

            @Override
            public Set<String> getSupportedModels() {
                return Set.of();
            }

            @Override
            public boolean isModelAvailable(String modelName) {
                return false;
            }
        };
    }

    private StreamingHandler noStreaming() {
        return new StreamingHandler() {
            @Override
            public Flux<String> handleStreaming(ChatClient chatClient, ExecutionContext context, ChatModel selectedModel) {
                return Flux.empty();
            }

            @Override
            public Flux<String> handleStreamingWithTools(ChatClient chatClient, ExecutionContext context, ChatModel selectedModel) {
                return Flux.empty();
            }
        };
    }
}
