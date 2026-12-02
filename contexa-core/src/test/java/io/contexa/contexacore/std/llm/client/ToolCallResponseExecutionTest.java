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

import io.contexa.contexacore.config.TieredLLMProperties;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.std.advisor.core.AdvisorRegistry;
import io.contexa.contexacore.std.llm.handler.DefaultStreamingHandler;
import io.contexa.contexacore.std.llm.strategy.ModelSelectionStrategy;
import io.contexa.contexacore.std.pipeline.streaming.JsonStreamingProcessor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.chat.messages.AssistantMessage;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.model.ChatResponse;
import org.springframework.ai.chat.model.Generation;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.model.tool.ToolCallingChatOptions;
import org.springframework.ai.tool.ToolCallback;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.ai.tool.definition.ToolDefinition;
import reactor.core.publisher.Flux;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Who runs the tools a model asks for. By default the tool calls run the tools and send their results back to the
 * model, as the model's own tool execution did. A caller that runs the tools itself (for example after an approval)
 * asks the response calls not to run them and gets the model's tool calls back; in Spring AI 1 it turned the model's
 * tool execution off on the prompt options, an option Spring AI 2 no longer has.
 */
class ToolCallResponseExecutionTest {

    private static final AtomicInteger PROVIDER_RUNS = new AtomicInteger();

    static class ApprovalTools {

        @Tool(description = "Looks up the approval of a project transfer")
        String lookupApproval(String project) {
            PROVIDER_RUNS.incrementAndGet();
            return "approved";
        }
    }

    @Test
    @DisplayName("The response call runs the tool the model asks for by default and returns the answer given after it")
    void theResponseCallRunsTheToolByDefault() {
        AtomicInteger modelCalls = new AtomicInteger();
        CountingCallback callback = new CountingCallback();
        UnifiedLLMOrchestrator orchestrator = orchestrator(askingForTheToolOnce(modelCalls));

        ChatResponse response = orchestrator
                .callToolCallbacksResponse(new Prompt("Is the transfer of GB-500 approved?"), new ToolCallback[] {callback})
                .block(Duration.ofSeconds(10));

        assertThat(callback.runs.get()).isEqualTo(1);
        assertThat(modelCalls.get()).isEqualTo(2);
        assertThat(response).isNotNull();
        assertThat(response.hasToolCalls()).isFalse();
        assertThat(response.getResult().getOutput().getText()).contains("The transfer is approved");
    }

    @Test
    @DisplayName("A response call asked not to run tools gives the model's tool calls back and runs no tool")
    void aResponseCallAskedNotToRunToolsLeavesTheToolCallsToTheCaller() {
        AtomicInteger modelCalls = new AtomicInteger();
        CountingCallback callback = new CountingCallback();
        UnifiedLLMOrchestrator orchestrator = orchestrator(askingForTheToolOnce(modelCalls));

        ChatResponse response = orchestrator
                .callToolCallbacksResponse(new Prompt("Is the transfer of GB-500 approved?"),
                        new ToolCallback[] {callback}, false)
                .block(Duration.ofSeconds(10));

        assertThat(callback.runs.get()).isZero();
        assertThat(modelCalls.get()).isEqualTo(1);
        assertThat(response).isNotNull();
        assertThat(response.hasToolCalls()).isTrue();
        assertThat(response.getResult().getOutput().getToolCalls())
                .extracting(AssistantMessage.ToolCall::name).containsExactly("lookupApproval");
    }

    @Test
    @DisplayName("A response call with tool providers asked not to run tools gives the tool calls back without running them")
    void aProviderResponseCallAskedNotToRunToolsLeavesTheToolCallsToTheCaller() {
        AtomicInteger modelCalls = new AtomicInteger();
        PROVIDER_RUNS.set(0);
        UnifiedLLMOrchestrator orchestrator = orchestrator(askingForTheToolOnce(modelCalls));

        ChatResponse response = orchestrator
                .callToolsResponse(new Prompt("Is the transfer of GB-500 approved?"), List.of(new ApprovalTools()), false)
                .block(Duration.ofSeconds(10));

        assertThat(PROVIDER_RUNS.get()).isZero();
        assertThat(modelCalls.get()).isEqualTo(1);
        assertThat(response).isNotNull();
        assertThat(response.hasToolCalls()).isTrue();
    }

    @Test
    @DisplayName("A response call asked to run tools runs the tool of a tool provider as by default")
    void aProviderResponseCallAskedToRunToolsRunsTheTool() {
        AtomicInteger modelCalls = new AtomicInteger();
        PROVIDER_RUNS.set(0);
        UnifiedLLMOrchestrator orchestrator = orchestrator(askingForTheToolOnce(modelCalls));

        ChatResponse response = orchestrator
                .callToolsResponse(new Prompt("Is the transfer of GB-500 approved?"), List.of(new ApprovalTools()), true)
                .block(Duration.ofSeconds(10));

        assertThat(PROVIDER_RUNS.get()).isEqualTo(1);
        assertThat(modelCalls.get()).isEqualTo(2);
        assertThat(response).isNotNull();
        assertThat(response.hasToolCalls()).isFalse();
    }

    @Test
    @DisplayName("The text call still runs the tool the model asks for and returns the answer given after it")
    void theTextCallStillRunsTheTool() {
        AtomicInteger modelCalls = new AtomicInteger();
        CountingCallback callback = new CountingCallback();
        UnifiedLLMOrchestrator orchestrator = orchestrator(askingForTheToolOnce(modelCalls));

        String answer = orchestrator
                .callToolCallbacks(new Prompt("Is the transfer of GB-500 approved?"), new ToolCallback[] {callback})
                .block(Duration.ofSeconds(10));

        assertThat(callback.runs.get()).isEqualTo(1);
        assertThat(modelCalls.get()).isEqualTo(2);
        assertThat(answer).contains("The transfer is approved");
    }

    /** A model that asks for lookupApproval on its first call and answers in text once the tool result is back. */
    private static ChatModel askingForTheToolOnce(AtomicInteger modelCalls) {
        return new ChatModel() {
            @Override
            public ChatResponse call(Prompt prompt) {
                if (modelCalls.incrementAndGet() == 1) {
                    AssistantMessage toolCall = AssistantMessage.builder()
                            .content("")
                            .toolCalls(List.of(new AssistantMessage.ToolCall("call-1", "function", "lookupApproval",
                                    "{\"project\":\"GB-500\"}")))
                            .build();
                    return new ChatResponse(List.of(new Generation(toolCall)));
                }
                return new ChatResponse(List.of(new Generation(new AssistantMessage("The transfer is approved."))));
            }

            @Override
            public Flux<ChatResponse> stream(Prompt prompt) {
                return Flux.just(call(prompt));
            }

            @Override
            public ChatOptions getOptions() {
                return ToolCallingChatOptions.builder().build();
            }
        };
    }

    private static UnifiedLLMOrchestrator orchestrator(ChatModel model) {
        TieredLLMProperties properties = new TieredLLMProperties();
        return new UnifiedLLMOrchestrator(selecting(model),
                new DefaultStreamingHandler(properties, new JsonStreamingProcessor()), properties,
                new AdvisorRegistry(), new SecurityPlaneProperties());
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

    /** A tool callback that counts how often it runs. */
    private static final class CountingCallback implements ToolCallback {

        private final AtomicInteger runs = new AtomicInteger();

        @Override
        public ToolDefinition getToolDefinition() {
            return ToolDefinition.builder()
                    .name("lookupApproval")
                    .description("Looks up the approval of a project transfer")
                    .inputSchema("{\"type\":\"object\",\"properties\":{\"project\":{\"type\":\"string\"}}}")
                    .build();
        }

        @Override
        public String call(String toolInput) {
            runs.incrementAndGet();
            return "approved";
        }
    }
}
